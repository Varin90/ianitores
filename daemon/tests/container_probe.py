"""Helpers for container_smoke.py; disposable secrets never leave its volume."""

import asyncio
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
from uuid import uuid4

import aiohttp

from fixtures import PKI, desired, bundle

DATA = Path("/data")


def provision():
    os.umask(0o077)
    control, vpn = PKI(), PKI()
    server, server_key = control.issue("openvpn", server=True)
    client, client_key = control.issue("ianitores-webapp")
    device, device_key = vpn.issue("smoke-device")
    files = {"control-ca.crt": control.pem(control.ca), "server.crt": control.pem(server),
             "server.key": control.private(server_key), "webapp.crt": control.pem(client),
             "webapp.key": control.private(client_key), "vpn-ca.crt": vpn.pem(vpn.ca),
             "device.crt": vpn.pem(device), "device.key": vpn.private(device_key)}
    for name, value in files.items():
        (DATA / name).write_text(value)
    (DATA / 'identity.json').write_text(json.dumps({
        'webapp_url': 'https://unavailable.example', 'webapp_ca': control.pem(control.ca),
        'daemon_id': str(uuid4()), 'enrollment_id': str(uuid4()), 'token': 'component-test-peer',
        'cert': control.pem(server), 'key': control.private(server_key),
        'ca': control.pem(control.ca), 'client_id': 'ianitores-webapp'}))
    body = desired(vpn.material())
    body["config"]["allowed_destinations"] = ["203.0.113.10/32"]
    (DATA / "request.json").write_text(json.dumps({"id": str(uuid4()), "body": body}))


def target():
    for address in ("203.0.113.10/32", "203.0.113.11/32"):
        subprocess.run(["ip", "addr", "add", address, "dev", "lo"], check=True)
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"reachable")
        def log_message(self, *args):
            pass
    subprocess.run(['ip', '-6', 'addr', 'add', 'fd99::10/128', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', 'fd99::11/128', 'dev', 'lo'], check=True)
    class IPv6Server(http.server.HTTPServer):
        address_family = socket.AF_INET6
        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            super().server_bind()
    ipv6 = IPv6Server(('::', 8080), Handler)
    threading.Thread(target=ipv6.serve_forever, daemon=True).start()
    http.server.HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()


async def probe():
    request = json.loads((DATA / "request.json").read_text())
    context = ssl.create_default_context(cafile=str(DATA / "control-ca.crt"))
    context.load_cert_chain(DATA / "webapp.crt", DATA / "webapp.key")
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context), timeout=aiohttp.ClientTimeout(total=5),
                                   headers={'Authorization': 'Bearer component-test-peer'}) as api:
        endpoint = "https://openvpn:9443/v2"
        for attempt in range(30):
            try:
                async with api.get(endpoint + "/status") as response:
                    report = await response.json()
                snapshot = {"boot_id": report["boot_id"], "controller_id": str(uuid4()), "sequence": 1,
                    "instances": [bundle(request["id"], request["body"], Path("/run/ianitores"))]}
                async with api.put(endpoint + "/snapshot", json=snapshot) as response:
                    assert response.status in (200, 202), "desired state rejected"
                break
            except aiohttp.ClientConnectionError:
                await asyncio.sleep(0.5)
        else:
            raise AssertionError("API did not start")
        for attempt in range(50):
            async with api.get(endpoint + "/status") as response:
                state = (await response.json())["instances"][0]
            if state["observed_state"] == "running":
                break
            await asyncio.sleep(0.5)
        else:
            raise AssertionError("OpenVPN did not start: " + str(state["error"]))
        args = ["openvpn", "--client", "--proto", "udp4", "--remote", "openvpn", "1194", "--dev", "clienttun", "--dev-type", "tun",
                "--ca", str(DATA / "vpn-ca.crt"), "--cert", str(DATA / "device.crt"), "--key", str(DATA / "device.key"),
                "--remote-cert-tls", "server", "--disable-dco", "--verb", "3"]
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        ready = asyncio.Event()
        async def drain():
            tail = b""
            while chunk := await proc.stdout.read(4096):
                tail = (tail + chunk)[-8192:]
                if b"Initialization Sequence Completed" in tail:
                    ready.set()
        reader = asyncio.create_task(drain())
        try:
            await asyncio.wait_for(ready.wait(), 20)
            def reachable(host, port):
                try:
                    with socket.create_connection((host, port), timeout=2) as connection:
                        connection.sendall(b"GET / HTTP/1.0\r\n\r\n")
                        return b"200" in connection.recv(1024)
                except OSError:
                    return False
            def can_connect(host, port):
                try:
                    with socket.create_connection((host, port), timeout=2):
                        return True
                except OSError:
                    return False
            assert await asyncio.to_thread(reachable, "203.0.113.10", 8080), "Allowed traffic failed; routes: " + subprocess.check_output(["ip", "-4", "route"], text=True)
            subprocess.run(["ip", "route", "add", "203.0.113.11/32", "via", "10.88.0.1", "dev", "clienttun"], check=True)
            assert not await asyncio.to_thread(can_connect, "203.0.113.11", 8080), "Denied destination was reachable"
            assert not await asyncio.to_thread(can_connect, "10.88.0.1", 9443), "Control API reachable over VPN"
            target_ip = sys.argv[2]
            subprocess.run(["ip", "route", "add", target_ip + "/32", "via", "10.88.0.1", "dev", "clienttun"], check=True)
            assert not await asyncio.to_thread(can_connect, target_ip, 8080), "Docker network reachable over VPN"
            print("PASS: mTLS API, real client traffic, destination isolation, API isolation, Docker-network isolation", flush=True)
        finally:
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()
            await reader


if __name__ == "__main__":
    if sys.argv[1] == "provision":
        provision()
    elif sys.argv[1] == "target":
        target()
    else:
        asyncio.run(probe())
