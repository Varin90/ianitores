"""HTTPS acceptance probe, executed inside the isolated webapp container."""
import http.cookiejar
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zipfile


class CSRFParser(HTMLParser):
    token = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "csrfmiddlewaretoken":
            self.token = attrs.get("value")


def main():
    root = Path("/var/lib/ianitores")
    context = ssl.create_default_context(cafile=str(root / "secrets/webapp-server.crt"))
    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar))
    origin = "https://localhost:8443"

    def get(path):
        with client.open(origin + path, timeout=10) as response:
            return response.read(), dict(response.headers)

    def post(path, values, page=None):
        body, _ = get(page or path)
        parser = CSRFParser()
        parser.feed(body.decode())
        assert parser.token, "CSRF input missing"
        data = urllib.parse.urlencode({**values, "csrfmiddlewaretoken": parser.token}, doseq=True).encode()
        request = urllib.request.Request(origin + path, data=data, headers={"Referer": origin + (page or path)})
        with client.open(request, timeout=10) as response:
            return response.read(), dict(response.headers)

    password = (root / "bootstrap-password").read_text()
    body, headers = post("/login/", {"username": "administrator", "password": password})
    assert b"Your network starts here" in body
    assert "frame-ancestors 'none'" in headers.get("Content-Security-Policy", "")
    assert headers.get("Cache-Control") == "no-store"
    cookies = list(jar)
    assert all(c.secure for c in cookies), "Cookies must be HTTPS-only"
    for path, mime in (("/static/app.css", "text/css"), ("/static/doorway.svg", "image/svg+xml")):
        content, static_headers = get(path)
        assert mime in static_headers.get("Content-Type", ""), "Static asset MIME type missing"
    body, _ = post("/instances/new/", {"name": "Office Europe", "description": "Production VPN", "endpoint": "vpn.example.test",
                   "port": 1194, "subnet": "10.88.0.0/24", "allowed_destinations": "192.168.50.0/24", "dns_servers": "192.168.50.53",
                   "max_clients": 32, "keepalive_interval": 10, "keepalive_timeout": 60})
    assert b"Office Europe" in body and b"Pending delivery" in body and b"Unknown" in body
    match = re.search(rb"/instances/([a-f0-9-]{36})/", body)
    assert match, "Created instance missing"
    ident = match.group(1).decode()
    body, _ = get(f"/instances/{ident}/?tab=configuration")
    assert b"server 10.88.0.0 255.255.255.0" in body
    assert b"BEGIN PRIVATE KEY" not in body
    body, headers = post(f"/instances/{ident}/bundle/", {}, page=f"/instances/{ident}/?tab=configuration")
    archive = zipfile.ZipFile(io.BytesIO(body))
    manifest = json.loads(archive.read("manifest.json"))
    assert manifest["desired_state"] == "stopped" and manifest["revision"] == 1
    assert "ca.key" not in archive.namelist()
    assert b"BEGIN PRIVATE KEY" in archive.read("server.key")
    assert archive.read("server.conf").decode().splitlines()[-1] == 'push "dhcp-option DNS 192.168.50.53"'
    for path in ("/overview/", "/users/", "/groups/", "/activity/", "/administration/"):
        get(path)
    try:
        get("/health/")
        raise AssertionError("Public health endpoint should be denied")
    except urllib.error.HTTPError as error:
        assert error.code == 403
    body, _ = get("/")
    # Export an inert screen for design review; omit CSRF inputs and session data.
    preview = re.sub(r'<input[^>]*name="csrfmiddlewaretoken"[^>]*>', '', body.decode())
    (root / "preview.html").write_text(preview)
    print("PASS: Apache HTTPS, login, CSRF, secure cookies, generated config and ZIP, UI pages, private health endpoint")


if __name__ == "__main__":
    main()
