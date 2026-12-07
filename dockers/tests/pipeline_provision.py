"""Disposable control PKI; no secrets are returned to the host."""

import os
from pathlib import Path
import secrets
import sys

sys.path.insert(0, "/daemon-tests")
from fixtures import PKI

os.umask(0o077)
authority = PKI()
server, server_key = authority.issue("openvpn", server=True)
client, client_key = authority.issue("ianitores-webapp")
for directory, values in ((Path("/daemon-secrets"), {
        "control-ca.crt": authority.pem(authority.ca), "server.crt": authority.pem(server), "server.key": authority.private(server_key)}),
        (Path("/web/secrets"), {"control-ca.crt": authority.pem(authority.ca),
        "client.crt": authority.pem(client), "client.key": authority.private(client_key)})):
    for name, value in values.items():
        path = directory / name
        path.write_text(value)
        os.chmod(path, 0o600)
        if str(directory).startswith("/web"):
            os.chown(path, 10001, 10001)
password = Path("/web/bootstrap-password")
password.write_text(secrets.token_urlsafe(24))
os.chown(password, 10001, 10001)
os.chown("/profiles", 10001, 10001)
os.chmod("/profiles", 0o750)
