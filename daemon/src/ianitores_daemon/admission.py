"""Certificate-bound per-user connection limits via OpenVPN's private Unix API."""

import asyncio
import re

from .options import device_limit


async def manage(path, config, process, counters):
    reader = writer = None
    async with asyncio.timeout(15):
        while process.returncode is None:
            try:
                reader, writer = await asyncio.open_unix_connection(str(path), limit=8192)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                await asyncio.sleep(.05)
    if writer is None:
        raise RuntimeError('OpenVPN device admission unavailable')
    sessions = {}
    counters['active_connections'] = 0
    limit = device_limit(config)
    devices = config.get('devices', {})
    event = None
    common_name = None
    env_count = 0
    try:
        writer.write(b'hold release\n')
        await writer.drain()
        while line := await reader.readline():
            text = line.decode('utf-8', errors='strict').rstrip('\r\n')
            if text.startswith('>CLIENT:') and not text.startswith('>CLIENT:ENV,'):
                event = text[8:].split(',')
                common_name, env_count = None, 0
                if event[0] == 'DISCONNECT' and len(event) == 2:
                    sessions.pop(event[1], None)
                    counters['active_connections'] = len(sessions)
            elif text.startswith('>CLIENT:ENV,') and event:
                env_count += 1
                if env_count > 256:
                    raise ValueError('Oversized device admission event')
                value = text[12:]
                if value.startswith('common_name='):
                    common_name = value[12:]
                if value != 'END':
                    continue
                if event[0] in ('CONNECT', 'REAUTH'):
                    if len(event) != 3 or any(not re.fullmatch(r'[0-9]{1,10}', n) for n in event[1:]):
                        raise ValueError('Malformed device admission event')
                    cid, kid = event[1:]
                    user = devices.get(common_name)
                    used = sum(u == user for i, u in sessions.items() if i != cid)
                    if user and used < limit and (cid in sessions or len(sessions) < config['max_clients']):
                        # Reserve before ACK, including concurrent handshakes.
                        sessions[cid] = user
                        counters['active_connections'] = len(sessions)
                        writer.write(f'client-auth-nt {cid} {kid}\n'.encode())
                    else:
                        counters['denied_connections'] += 1
                        writer.write(f'client-deny {cid} {kid} "Device policy denied"\n'.encode())
                        if event[0] == 'REAUTH':
                            writer.write(f'client-kill {cid}\n'.encode())
                event = None
                await writer.drain()
        raise RuntimeError('Device admission connection closed')
    finally:
        writer.close()
        await writer.wait_closed()
