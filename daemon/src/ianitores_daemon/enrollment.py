"""First provisioning only; saved pairing always overrides deployment ENV."""
import asyncio
import base64
import json
import os
from pathlib import Path
import ssl
from uuid import uuid4
from urllib.parse import urlsplit

import aiohttp
from .state import atomic_write

STATE = Path('/var/lib/ianitores-daemon')


def origin(value):
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or
            parsed.path or parsed.query or parsed.fragment):
        raise ValueError('Enrollment requires an HTTPS origin')
    return value


def context(ca):
    return ssl.create_default_context(cadata=ca or None)


async def exchange(owner, token, body):
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10), trust_env=False) as client:
        async with client.post(origin(owner['webapp_url']) + '/api/enroll/', json=body,
                headers={'Authorization': 'Bearer ' + token}, ssl=context(owner['webapp_ca']),
                allow_redirects=False) as response:
            if response.status != 200:
                raise ValueError('Enrollment rejected')
            raw = await response.content.read(65537)
            if len(raw) > 65536:
                raise ValueError('Oversized enrollment response')
            return json.loads(raw)


async def provision():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    saved = STATE / 'identity.json'
    boot = str(uuid4())
    if saved.exists():
        owner = json.loads(saved.read_text())  # Corruption never opens bootstrap.
        for field in ('webapp_url', 'webapp_ca', 'enrollment_id', 'daemon_id', 'token', 'cert', 'key', 'ca', 'client_id'):
            if not isinstance(owner[field], str) or (not owner[field] and field != 'webapp_ca'):
                raise ValueError('Corrupt provisioned identity')
    else:
        attempt = STATE / 'attempt.json'
        if attempt.exists():
            owner = json.loads(attempt.read_text())
        else:
            if any(STATE.iterdir()):
                raise ValueError('Incomplete daemon identity; operator recovery required')
            ca = os.getenv('IANITORES_WEBAPP_CA_B64', '')
            owner = {'webapp_url': origin(os.environ['IANITORES_WEBAPP_URL']),
                     'webapp_ca': base64.b64decode(ca, validate=True).decode() if ca else '',
                     'daemon_id': os.environ['IANITORES_DAEMON_ID'], 'enrollment_id': str(uuid4())}
            atomic_write(attempt, json.dumps(owner).encode())
        token = os.environ['IANITORES_INIT_TOKEN']
        while True:
            try:
                result = await exchange(owner, token, {key: owner[key] for key in ('daemon_id', 'enrollment_id')} | {'boot_id': boot})
                if set(result) != {'cert', 'key', 'ca', 'client_id', 'token', 'daemon_id'} or result['daemon_id'] != owner['daemon_id']:
                    raise ValueError('Invalid issued identity')
                owner.update(result)
                atomic_write(saved, json.dumps(owner).encode())
                break
            except (aiohttp.ClientError, TimeoutError, ValueError):
                await asyncio.sleep(3)
    # Materialize only from the saved unique identity, never from ENV file options.
    for name, field in (('server.crt', 'cert'), ('server.key', 'key'), ('control-ca.crt', 'ca')):
        atomic_write(STATE / name, owner[field].encode())
    return owner, boot


async def confirm(owner, boot):
    body = {key: owner[key] for key in ('daemon_id', 'enrollment_id')} | {'boot_id': boot}
    while True:
        try:
            await exchange(owner, owner['token'], body)
            return
        except (aiohttp.ClientError, TimeoutError, ValueError):
            await asyncio.sleep(3)
