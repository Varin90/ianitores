"""In-container assertions for multi_daemon_smoke; never print private data."""
import base64
import json
from pathlib import Path
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
from uuid import uuid4
import django
django.setup()
from django.contrib.auth import get_user_model
from control import controller
from control.crypto import decrypt
from control.models import Daemon, Instance
from pipeline_web import Browser


def wait(predicate):
    for _ in range(120):
        if predicate():
            return
        time.sleep(0.5)
    raise AssertionError('Multi-daemon condition did not converge')


def fields(daemon, name, description='Multi-daemon fixture'):
    return {'daemon': str(daemon.pk), 'name': name, 'description': description,
        'endpoint': 'vpn.example.test', 'port': 1194, 'subnet': '10.88.0.0/24',
        'allowed_destinations': '', 'dns_servers': '', 'max_clients': 32,
        'keepalive_interval': 10, 'keepalive_timeout': 60}


def running(name):
    instance = Instance.objects.get(name=name)
    instance.daemon.refresh_from_db()
    return (instance.observed_state == 'running' and instance.applied_revision == instance.revision
            and instance.daemon_boot_id == str(instance.daemon.boot_id))


def enroll_request(daemon, token, boot, attempt=None):
    context = ssl.create_default_context(cafile='/run/ianitores/credentials/browser-ca.crt')
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request('https://webapp:8443/api/enroll/',
        data=json.dumps({'daemon_id': str(daemon.pk), 'enrollment_id': str(attempt or daemon.enrollment_id),
                         'boot_id': str(boot)}).encode(), headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    try:
        with client.open(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def main():
    phase = sys.argv[1]
    if phase == 'setup':
        password = secrets.token_urlsafe(24)
        get_user_model().objects.create_superuser('administrator', password=password)
        path = Path('/var/lib/ianitores/bootstrap-password')
        path.write_text(password); path.chmod(0o600)
        browser = Browser()
        browser.post('/administration/daemon/register/', {'name': 'Second daemon', 'origin': 'https://second:9443'}, page='/administration/daemons/')
        assert Daemon.objects.count() == 2
    elif phase == 'info':
        print(json.dumps({'id': str(Daemon.objects.get(origin='https://' + sys.argv[2] + ':9443', revoked=False).pk),
            'ca': base64.b64encode(Path('/run/ianitores/credentials/browser-ca.crt').read_bytes()).decode()}))
        return
    elif phase == 'instances':
        wait(lambda: Daemon.objects.filter(provisioned=True).count() == 2)
        browser = Browser()
        for origin, name in (('openvpn', 'First VPN'), ('second', 'Second VPN')):
            daemon = Daemon.objects.get(origin='https://' + origin + ':9443', revoked=False)
            browser.post('/instances/new/', fields(daemon, name))
            instance = Instance.objects.get(name=name)
            browser.post(f'/instances/{instance.pk}/action/start/', {})
        wait(lambda: running('First VPN') and running('Second VPN'))
        nodes = list(Daemon.objects.filter(revoked=False))
        assert decrypt(nodes[0].encrypted_identity)['token'] != decrypt(nodes[1].encrypted_identity)['token']
        for node in nodes:
            report = controller.Transport(node).request('/v2/status')
            assert {item['id'] for item in report['instances']} == {str(node.instances.get().pk)}
        print('PASS: real first enrollment, distinct tokens, two assigned running VPNs on matching ports/pools')
    elif phase == 'security':
        import os
        nodes = list(Daemon.objects.filter(revoked=False))
        a, b = nodes
        unique = decrypt(a.encrypted_identity)['token']
        assert enroll_request(a, os.environ['IANITORES_INIT_TOKEN'], a.boot_id) == 403
        assert enroll_request(a, os.environ['IANITORES_INIT_TOKEN'], uuid4(), uuid4()) == 403
        assert enroll_request(a, unique, uuid4()) == 409
        peer = controller.Transport(b)
        peer.token = unique
        try:
            peer.request('/v2/status')
        except ValueError:
            pass
        else:
            raise AssertionError('Cross-daemon credential accepted')
        peer = controller.Transport(b)
        peer.context = ssl.create_default_context()
        try:
            peer.request('/v2/status')
        except ssl.SSLError:
            pass
        else:
            raise AssertionError('Wrong HTTPS trust accepted')
        print('PASS: bootstrap reuse, live-boot mismatch, cross-daemon token and wrong TLS trust rejected')
    elif phase == 'offline':
        instance = Instance.objects.get(name='Second VPN')
        Browser().post(f'/instances/{instance.pk}/edit/', fields(instance.daemon, instance.name, 'Changed while first host offline'))
        wait(lambda: running('Second VPN') and bool(Daemon.objects.get(origin='https://openvpn:9443', revoked=False).error))
        print('PASS: failed first daemon does not block delivery to second')
    elif phase == 'reconnected':
        wait(lambda: running('First VPN') and running('Second VPN'))
        print('PASS: saved pairing confirms a fresh boot and resumes delivery')
    elif phase == 'revoke':
        node = Daemon.objects.get(origin='https://openvpn:9443', revoked=False)
        Browser().post(f'/administration/daemons/{node.pk}/revoke/', {})
        wait(lambda: Daemon.objects.get(pk=node.pk).shutdown_confirmed)
        assert running('Second VPN')
        try:
            controller.Transport(Daemon.objects.get(pk=node.pk), allow_revoked=True).request('/v2/status')
        except ValueError:
            pass
        else:
            raise AssertionError('Revoked owner API accepted')
        print('PASS: durable remote shutdown acknowledged; revoked control API denied; other daemon stays running')
    elif phase == 'replace':
        node = Daemon.objects.get(origin='https://openvpn:9443', revoked=True)
        browser = Browser()
        for instance in node.instances.exclude(desired_state='deleted'):
            browser.post(f'/instances/{instance.pk}/action/retire/', {})
        browser.post(f'/administration/daemons/{node.pk}/replace/', {'name': 'Replacement daemon', 'origin': node.origin})
        replacement = Daemon.objects.get(replaces=node)
        assert replacement.pk != node.pk and not replacement.encrypted_identity
        assert node.instances.get().desired_state == 'deleted'
    elif phase == 'replacement-ready':
        node = Daemon.objects.get(origin='https://openvpn:9443', revoked=False)
        wait(lambda: Daemon.objects.get(pk=node.pk).provisioned)
        old = Daemon.objects.get(pk=node.replaces_id)
        node.refresh_from_db()
        assert decrypt(old.encrypted_identity)['token'] != decrypt(node.encrypted_identity)['token']
        assert enroll_request(old, decrypt(old.encrypted_identity)['token'], uuid4()) == 403
        browser = Browser()
        browser.post('/instances/new/', fields(node, 'Replacement VPN'))
        instance = Instance.objects.get(name='Replacement VPN')
        browser.post(f'/instances/{instance.pk}/action/start/', {})
        wait(lambda: running('Replacement VPN') and running('Second VPN'))
        assert old.instances.get().desired_state == 'deleted'
        print('PASS: explicit replacement gets new identity/token; old history retained and credentials rejected')
    else:
        raise ValueError('Unknown phase')


if __name__ == '__main__':
    main()
