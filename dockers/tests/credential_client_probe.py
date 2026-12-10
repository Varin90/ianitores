"""Real TLS client acceptance/rejection; discard all raw OpenVPN output."""
import asyncio
import sys
import re


async def main():
    phase = sys.argv[1]
    process = await asyncio.create_subprocess_exec('/usr/sbin/openvpn', '--config', '/profiles/' + phase + '.ovpn',
        '--dev', 'lifecycleclient', '--dev-type', 'tun', '--disable-dco', '--ifconfig-noexec', '--route-noexec',
        '--route-nopull', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    ready = asyncio.Event()
    errors = set()
    diagnostics = set()
    async def read():
        tail = b''
        while chunk := await process.stdout.read(4096):
            tail = (tail + chunk)[-8192:]
            if b'Initialization Sequence Completed' in tail:
                ready.set()
            for marker in (b'Options error', b'Permission denied', b'Cannot open TUN'):
                if marker in tail:
                    errors.add(marker.decode())
            for line in tail.decode(errors='replace').splitlines():
                if 'Options error' in line:
                    diagnostics.add(re.sub(r'[A-Za-z0-9+/=]{32,}', '<redacted>', line)[:240])
    reader = asyncio.create_task(read())
    try:
        try:
            await asyncio.wait_for(ready.wait(), 20 if phase == 'new' else 6)
            if phase != 'new':
                raise AssertionError('Old client certificate connected after retirement')
            print('PASS: renewed generated client profile completes real OpenVPN TLS handshake')
        except TimeoutError:
            if phase == 'new' or errors:
                raise AssertionError('Client setup failed: ' + str(sorted(errors)) + ' ' + str(sorted(diagnostics))) from None
            print('PASS: old client certificate rejected despite trusting the new server CA')
    finally:
        if process.returncode is None:
            process.terminate()
        await process.wait()
        await reader


if __name__ == '__main__':
    asyncio.run(main())
