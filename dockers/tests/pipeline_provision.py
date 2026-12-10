"""Disposable integration identities issued by the real DB vault; never host logs."""
import json
import os
from pathlib import Path
import secrets
from uuid import uuid4
from ianitores.bootstrap import main
main()
from django.conf import settings
from control.models import Installation, Daemon
from control.credential_store import unlock
from control.deployment_pki import issue
from control.crypto import encrypt
root, credentials = unlock(Installation.objects.get(), os.environ['IANITORES_MAIN_SECRET'])
settings.DATA_KEY = root
pair = issue(credentials['control_ca'], ['openvpn'])
ident = str(uuid4())
identity = {**pair, 'ca': credentials['control_ca']['ca_cert'], 'client_id': 'ianitores-webapp',
            'token': secrets.token_urlsafe(32), 'daemon_id': ident}
Daemon.objects.all().delete()
attempt = str(uuid4())
Daemon.objects.create(id=ident, name='Pipeline', origin=settings.DAEMON_URL,
                      encrypted_identity=encrypt(identity), enrollment_id=attempt)
owner = {**identity, 'webapp_url': 'https://webapp:8443', 'webapp_ca': credentials['browser_ca']['ca_cert'],
         'enrollment_id': attempt}
path = Path('/daemon-secrets/identity.json')
path.write_text(json.dumps(owner))
path.chmod(0o600)
password = Path('/web/bootstrap-password')
password.write_text(secrets.token_urlsafe(24))
password.chmod(0o600)
for path in Path('/var/lib/ianitores').rglob('*'):
    os.chown(path, 10001, 10001)
os.chown('/var/lib/ianitores',10001,10001)
os.chown('/profiles',10001,10001)
os.chmod('/profiles',0o750)
