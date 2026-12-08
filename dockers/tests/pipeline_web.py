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
                "dns_servers": "", "max_clients": 32, "keepalive_interval": 5, "keepalive_timeout": 15})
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
    elif phase in ("stop", "retire"):
        item = Instance.objects.get(name="Beta" if phase == "stop" else "Alpha")
        browser.post(f"/instances/{item.pk}/action/{phase}/", {})
        wait(["running", "stopped"] if phase == "stop" else ["stopped", "stopped"])
        print("PASS: HTTPS " + phase + " delivered and applied")


if __name__ == "__main__":
    main()
