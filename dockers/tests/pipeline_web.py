"""Exercise real Apache forms; inspect controller observations from its database."""

import http.cookiejar
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request

import django
django.setup()
from control.models import DeviceCertificate, Instance, VPNUser

ROOT = Path("/var/lib/ianitores")


class Token(HTMLParser):
    value = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "csrfmiddlewaretoken":
            self.value = attrs["value"]


class Browser:
    def __init__(self):
        context = ssl.create_default_context(cafile='/run/ianitores/credentials/browser-ca.crt')
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.post("/login/", {"username": "administrator", "password": (ROOT / "bootstrap-password").read_text()})

    def get(self, path):
        with self.client.open("https://localhost:8443" + path, timeout=10) as response:
            return response.read()

    def post(self, path, values, page=None):
        parser = Token()
        parser.feed(self.get(page or path).decode())
        assert parser.value, "CSRF token missing"
        data = urllib.parse.urlencode({**values, "csrfmiddlewaretoken": parser.value}, doseq=True).encode()
        request = urllib.request.Request("https://localhost:8443" + path, data=data,
                                         headers={"Referer": "https://localhost:8443" + (page or path)})
        with self.client.open(request, timeout=10) as response:
            return response.read()


def wait(states):
    from control.controller import Transport
    boot_id = Transport().request("/v2/status")["boot_id"]
    for _ in range(90):
        items = list(Instance.objects.order_by("name"))
        if len(items) == len(states) and all(i.daemon_boot_id == boot_id and i.observed_state == s and i.applied_revision == i.revision for i, s in zip(items, states)):
            return items
        time.sleep(0.5)
    raise AssertionError("Pipeline did not converge: " + str([(i.name, i.desired_state, i.observed_state, i.runtime_error) for i in items]))


def main():
    phase = sys.argv[1]
    if phase == "wait":
        wait(sys.argv[2:])
        print("PASS: database records applied revisions and observed states")
        return
    browser = Browser()
    if phase == "setup":
        for offset, name in enumerate(("Alpha", "Beta")):
            response = browser.post("/instances/new/", {"name": name, "description": "Disposable integration test", "endpoint": "openvpn",
                "port": 1194 + offset, "subnet": f"10.{88+offset}.0.0/24", "allowed_destinations": "203.0.113.10/32",
                "dns_servers": "", "max_clients": 32, "keepalive_interval": 5, "keepalive_timeout": 15,
                **({'protocol': 'tcp', 'enable_ipv6': 'on', 'allowed_destinations': '203.0.113.10/32 fd99::10/128',
                    'dh_param_bits': 2048, 'encryption_cipher': 'AES-128-GCM', 'hash_algorithm': 'SHA256',
                    'dns_search_domain': 'pipeline.internal', 'tunnel_mtu': 1400, 'debug_output': 'on'} if offset else
                   {'fragment_mtu': 1300, 'mss_mtu': 1300, 'multihome': 'on', 'debug_output': 'on', 'max_devices': 2})})
            assert name.encode() in response and Instance.objects.filter(name=name).exists(), "Instance form failed"
        browser.post("/users/new/", {"name": "Pipeline user", "email": "", "enabled": "on"})
        user = VPNUser.objects.get(name="Pipeline user")
        items = list(Instance.objects.order_by("name"))
        browser.post("/groups/new/", {"name": "Pipeline access", "members": [str(user.pk)], "instances": [str(i.pk) for i in items]})
        for i in items:
            profile = browser.post(f"/instances/{i.pk}/devices/", {"user": str(user.pk), "label": i.name}, page=f"/instances/{i.pk}/?tab=certificates")
            assert b"<key>" in profile, "Device profile generation failed"
            (Path("/profiles") / (i.name + ".ovpn")).write_bytes(profile)
            os.chmod(Path("/profiles") / (i.name + ".ovpn"), 0o640)
            browser.post(f"/instances/{i.pk}/action/start/", {})
        wait(["running", "running"])
        print("PASS: HTTPS login/CSRF, two instance forms, user/group grants, one-time profiles, starts and applied observations")
    elif phase == "revoke":
        device = DeviceCertificate.objects.get(label="Alpha")
        browser.post(f"/devices/{device.pk}/revoke/", {}, page=f"/instances/{device.instance_id}/?tab=certificates")
        wait(["running", "running"])
        print("PASS: HTTPS device revocation delivered and applied")
    elif phase.startswith('attached-'):
        from control.forms import InstanceForm
        item = Instance.objects.get(name='Alpha')
        form = InstanceForm.for_instance(item)
        values = {name: form[name].value() for name in form.fields if form[name].value() is not None}
        values['_advanced_present'] = '1'
        if phase == 'attached-block':
            values['allowed_destinations'] += '\n' + sys.argv[2] + '/32'
        elif phase == 'attached-enable':
            values['allow_attached_network_routing'] = 'on'
        elif phase == 'attached-disable':
            values['allow_attached_network_routing'] = 'False'
        elif phase == 'attached-clear':
            values['allowed_destinations'] = '203.0.113.10/32'
        browser.post(f'/instances/{item.id}/edit/', values)
        if phase == 'attached-block':
            for _ in range(60):
                item.refresh_from_db()
                if 'Allow Attached Network Routing' in item.runtime_error:
                    break
                time.sleep(.5)
            else:
                raise AssertionError('No specific attached-network delivery rejection')
            print('PASS: default attached-network blocking and specific UI error')
        elif phase == 'attached-disable':
            for _ in range(60):
                item.refresh_from_db()
                if item.observed_state == 'failed' and item.accepted_revision == item.revision:
                    break
                time.sleep(.5)
            else:
                raise AssertionError('Disabling attached routing did not stop conflicting VPN')
            print('PASS: disabling attached routing commits blocked intent and stops VPN')
        else:
            wait(['running', 'running'])
            print('PASS: ' + phase + ' delivered and applied')
    elif phase in ("stop", "retire"):
        item = Instance.objects.get(name="Beta" if phase == "stop" else "Alpha")
        browser.post(f"/instances/{item.pk}/action/{phase}/", {})
        wait(["running", "stopped"] if phase == "stop" else ["stopped", "stopped"])
        print("PASS: HTTPS " + phase + " delivered and applied")


if __name__ == "__main__":
    main()
