"""Real generated client profile and firewall checks; discard raw peer output."""

import asyncio
from pathlib import Path
import socket
import sys


async def main():
    phase = sys.argv[1]
    name = sys.argv[2] if len(sys.argv) > 2 else "Alpha"
    profile = Path("/profiles") / (name + ".ovpn")
    proc = await asyncio.create_subprocess_exec("openvpn", "--config", str(profile), "--dev", "pipelineclient",
            "--dev-type", "tun", "--disable-dco", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    ready = asyncio.Event()
    errors = set()
    async def drain():
        tail = b""
        while chunk := await proc.stdout.read(4096):
            tail = (tail + chunk)[-8192:]
            for marker in (b"Options error", b"Permission denied", b"VERIFY ERROR", b"TLS Error", b"Cannot open TUN"):
                if marker in tail:
                    errors.add(marker.decode())
            if b"Initialization Sequence Completed" in tail:
                ready.set()
    reader = asyncio.create_task(drain())
    try:
        if phase in ('revoked', 'blocked'):
            try:
                await asyncio.wait_for(ready.wait(), 8)
            except TimeoutError:
                assert proc.returncode is None and not errors.intersection({"Options error", "Permission denied", "Cannot open TUN"}), "Client setup failed"
                print('PASS: ' + phase + ' generated profile cannot reconnect')
            else:
                raise AssertionError("Revoked client connected")
            return
        try:
            await asyncio.wait_for(ready.wait(), 25)
        except TimeoutError:
            raise AssertionError("Client did not initialize; diagnostic categories: " + str(sorted(errors))) from None
        def reachable(host, port):
            try:
                with socket.create_connection((host, port), timeout=2) as connection:
                    connection.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    return b"200" in connection.recv(1024)
            except OSError:
                return False
        assert await asyncio.to_thread(reachable, "203.0.113.10", 8080), "Approved destination unreachable"
        if phase == 'attached':
            assert await asyncio.to_thread(reachable, sys.argv[3], 8080), 'Attached container unreachable after opt-in'
            print('PASS: explicitly allowed attached container reachable over VPN')
        if name == 'Beta':
            assert await asyncio.to_thread(reachable, 'fd99::10', 8080), 'Approved IPv6 destination unreachable'
            print('PASS: generated TCP profile carries real approved IPv6 HTTP traffic')
        gateway = "10.88.0.1" if name == "Alpha" else "10.89.0.1"
        route = await asyncio.create_subprocess_exec("ip", "route", "add", "203.0.113.11/32", "via", gateway, "dev", "pipelineclient")
        assert await route.wait() == 0
        assert not await asyncio.to_thread(reachable, "203.0.113.11", 8080), "Unapproved destination reachable"
        assert not await asyncio.to_thread(reachable, gateway, 9443), "Control API reachable over VPN"
        print("PASS: webapp-generated profile connects; allowed HTTP passes; unapproved destination and VPN-to-API blocked")
    finally:
        if proc.returncode is None:
            proc.terminate()
        await proc.wait()
        await reader


if __name__ == "__main__":
    asyncio.run(main())
