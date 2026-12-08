"""Run via webapp manage shell against an enrolled live stack; no secrets printed."""
import json
import os
import ssl
import urllib.error
import urllib.request
from uuid import uuid4
from control.controller import Transport, identity
from control.models import Daemon

daemon = Daemon.objects.get(slot=1)
assert daemon.provisioned and not daemon.revoked
transport = Transport()
report = transport.request('/v2/status')
assert report['controller_id'] == identity()
client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile='/run/ianitores/credentials/browser-ca.crt')))
body = {'daemon_id': str(daemon.id), 'enrollment_id': str(daemon.enrollment_id), 'boot_id': str(daemon.boot_id)}
for token, attempt in ((os.environ['IANITORES_INIT_TOKEN'], str(daemon.enrollment_id)),
                       ('wrong-token', str(daemon.enrollment_id)),
                       (os.environ['IANITORES_INIT_TOKEN'], str(uuid4()))):
    body['enrollment_id'] = attempt
    request = urllib.request.Request('https://webapp:8443/api/enroll/', data=json.dumps(body).encode(),
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    try:
        client.open(request, timeout=5)
    except urllib.error.HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError('Bootstrap takeover accepted')
transport.token = 'wrong-token'
try:
    transport.request('/v2/status')
except urllib.error.HTTPError as error:
    assert error.code == 403
else:
    raise AssertionError('Wrong peer token accepted by mTLS control API')
print('PASS: live enrollment confirmed; init-token takeover, replacement attempt and wrong control token rejected.')
