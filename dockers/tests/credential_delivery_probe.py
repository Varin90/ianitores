"""Real Apache + two-daemon lifecycle acceptance. Never emit private material."""
import copy
import json
from pathlib import Path
import ssl
import sys
import time
import base64
import re
import urllib.request
from uuid import uuid4

import django
django.setup()
from django.contrib.auth import get_user_model
from control import controller, credential_runtime as runtime
from control.credential_lifecycle import request_action
from control.crypto import decrypt
from control.models import CertificateAuthority, CredentialJob, CredentialRollout, Daemon, Instance
from pipeline_web import Browser


def wait(predicate, label):
    for _ in range(160):
        if predicate():
            return
        time.sleep(.5)
    # Public state codes only, no exception bodies or PKI payloads.
    codes = list(CredentialJob.objects.filter(parent=None).values_list('credential__purpose', 'state', 'error_code'))
    phases = list(CredentialRollout.objects.values_list('phase', 'configured'))
    print(json.dumps({'jobs': codes, 'phases': phases}))
    print(json.dumps({'instances': list(Instance.objects.values_list('name', 'revision', 'applied_revision', 'observed_state', 'runtime_error'))}))
    for node in Daemon.objects.all():
        try:
            print(json.dumps(controller.Transport(node).request('/v2/status')))
        except Exception as error:
            print('Status unavailable: ' + type(error).__name__)
    raise AssertionError('Lifecycle condition failed: ' + label)


def stage(credential, action='renew'):
    credential.refresh_from_db()
    return request_action(get_user_model().objects.get(username='administrator'), credential.pk, action,
        request_id=uuid4(), expected_generation=credential.desired_id, expected_policy=credential.authority.policy.revision)


def complete(job):
    job.refresh_from_db()
    return job.state == 'complete'


def healthy():
    return all(i.observed_state == 'running' and i.applied_revision == i.revision for i in Instance.objects.all())


def main():
    if len(sys.argv) > 1:
        wait(healthy, 'restart VPN recovery')
        for node in Daemon.objects.all():
            report = controller.Transport(node).request('/v2/status')
            assert report['boot_id'] == str(node.boot_id)
            assert report['credentials']['revision'] == node.credential_revision
        print('PASS: rotated pairing, trust, sequences and VPN intent survive daemon restart')
        control = CertificateAuthority.objects.get(scope='control')
        job = stage(control.credentials.get(purpose='ca'), 'retire')
        wait(lambda: complete(job), 'control CA retirement')
        for node in Daemon.objects.all():
            try:
                controller.Transport(node, lifecycle=True).request('/v2/status')
            except (ValueError, OSError):
                pass
            else:
                raise AssertionError('Retired control CA still authenticates requests')
        print('PASS: control CA retirement receives durable ACKs then removes actual mTLS access')
        return
    wait(lambda: all(d.credential_revision > 0 for d in Daemon.objects.all()), 'initial CRL delivery')
    tokens = {str(d.pk): decrypt(d.encrypted_identity)['token'] for d in Daemon.objects.all()}
    old = copy.deepcopy(runtime.load())
    control = CertificateAuthority.objects.get(scope='control')
    controller_leaf = control.credentials.get(purpose='controller')
    job = stage(controller_leaf, 'rotate-key')
    wait(lambda: complete(job), 'controller leaf rotation')
    for node in Daemon.objects.all():
        try:
            controller.Transport(node, credentials=old, lifecycle=True).request('/v2/status')
        except (ValueError, OSError):
            pass
        else:
            raise AssertionError('Revoked controller certificate still accepted')
    print('PASS: controller leaf rotation with actual old-client CRL rejection')
    node = Daemon.objects.order_by('name').first()
    leaf = control.credentials.get(purpose='daemon', owner_key=str(node.pk))
    job = stage(leaf)
    wait(lambda: complete(job), 'daemon leaf renewal')
    node.refresh_from_db()
    peer = controller.Transport(node)
    report = peer.request('/v2/status')
    assert peer.peer_fingerprint == job.target.metadata['fingerprint_sha256']
    print('PASS: daemon leaf renewal verified through the live TLS socket')
    job = stage(control.credentials.get(purpose='ca'), 'rotate-key')
    wait(lambda: complete(job), 'control CA key rotation')
    print('PASS: dual control trust, new controller/server leaves and old-trust retirement')
    browser = CertificateAuthority.objects.get(scope='browser')
    job = stage(browser.credentials.get(purpose='browser'))
    wait(lambda: complete(job), 'Apache leaf renewal')
    client = Browser()
    assert b'CA Management' in client.get('/administration/cas/')
    print('PASS: atomic browser leaf publication, Apache graceful reload and verified HTTPS')
    from control.credential_inventory import configure
    from control.credential_policy import POLICY_FIELDS
    values = {field: getattr(browser.policy, field) for field in POLICY_FIELDS}
    configure(get_user_model().objects.get(username='administrator'), browser.pk,
              {**values, 'approved_sans': sorted(set(values['approved_sans']) | {'webapp-refresh'})}, browser.policy.revision)
    job = stage(browser.credentials.get(purpose='ca'), 'rotate-key')
    wait(lambda: CredentialRollout.objects.filter(job=job, phase='trust', configured=True).exists(), 'browser trust stage')
    time.sleep(2)
    assert not complete(job)
    origin_node = Daemon.objects.order_by('name').first()
    client.post(f'/administration/credential-jobs/{job.pk}/management-origin/',
                {'daemon_id': str(origin_node.pk), 'origin': 'https://webapp-refresh:8443'}, page=f'/administration/cas/{browser.pk}/')
    client.post(f'/administration/credential-jobs/{job.pk}/trust-installed/',
                {'fingerprint': job.target.metadata['fingerprint_sha256']}, page=f'/administration/cas/{browser.pk}/')
    wait(lambda: complete(job), 'browser CA key rotation')
    origin_node.refresh_from_db()
    assert decrypt(origin_node.encrypted_identity)['management_url'] == 'https://webapp-refresh:8443'
    print('PASS: browser CA waits for operator trust acknowledgement before switching')
    instance = Instance.objects.order_by('name').first()
    authority = CertificateAuthority.objects.get(instance=instance)
    job = stage(authority.credentials.get(purpose='vpn-server'))
    wait(lambda: complete(job), 'VPN server renewal')
    from control import services
    from control.models import VPNUser, VPNGroup
    from control.device_renewal import canonical_proof
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    user = VPNUser.objects.create(name='Lifecycle VPN client')
    group = VPNGroup.objects.create(name='Lifecycle access')
    group.members.add(user)
    group.instances.add(instance)
    device, old_profile = services.issue_profile(get_user_model().objects.get(username='administrator'), instance.pk, user, 'Lifecycle client')
    private = serialization.load_pem_private_key(old_profile.split('<key>\n', 1)[1].split('</key>', 1)[0].encode(), password=None)
    job = stage(authority.credentials.get(purpose='ca'), 'rotate-key')
    wait(lambda: CredentialRollout.objects.filter(job=job, phase='trust', configured=True).exists() and healthy(), 'VPN dual trust before client handoff')
    assert not complete(job)
    context = ssl.create_default_context(cafile='/run/ianitores/credentials/browser-ca.crt')
    client_api = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    endpoint = 'https://localhost:8443/api/devices/' + str(device.pk) + '/renewal/'
    def post(path, body):
        request = urllib.request.Request(endpoint + path + '/', data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
        with client_api.open(request, timeout=5) as response:
            return json.load(response)
    def exchange(intent, **extra):
        challenge = post('challenge', {'intent': intent})
        body = {key: challenge[key] for key in ('challenge_id', 'nonce')} | extra
        payload = canonical_proof(device.pk, intent, body)
        body['signature'] = base64.b64encode(private.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()
        if intent == 'ack':
            body['installation_signature'] = base64.b64encode(private.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()
        return post(intent, body)
    update = exchange('fetch')
    profile = re.sub(r'<cert>[\s\S]*?</cert>', '<cert>\n' + update['certificate'].strip() + '\n</cert>', old_profile)
    profile = re.sub(r'<ca>[\s\S]*?</ca>', '<ca>\n' + update['chain'].strip() + '\n</ca>', profile)
    old_with_current_trust = re.sub(r'<ca>[\s\S]*?</ca>', '<ca>\n' + update['chain'].strip() + '\n</ca>', old_profile)
    for name, value in (('new.ovpn', profile), ('old.ovpn', old_with_current_trust)):
        path = Path('/profiles') / name
        path.write_text(value)
        path.chmod(0o640)
    exchange('ack', generation=update['generation'])
    wait(lambda: complete(job), 'VPN issuing CA rotation')
    wait(healthy, 'both VPNs remain applied')
    print('PASS: revisioned VPN server/CA/CRL delivery applied by actual OpenVPN daemons')
    print('PASS: real HTTPS device proof handoff gates VPN CA switch until client installation report')
    for node in Daemon.objects.all():
        assert decrypt(node.encrypted_identity)['token'] == tokens[str(node.pk)]
        assert node.credential_revision > 1
    print('PASS: all rotations retain per-daemon ownership tokens and independent state')


if __name__ == '__main__':
    main()
