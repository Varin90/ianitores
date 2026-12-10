"""Opt-in Linux/TUN tests with real OpenVPN; no mocked processes or firewall."""

import asyncio
import copy
import os
from pathlib import Path
import signal
import tempfile
import unittest
from uuid import uuid4

from fixtures import PKI, desired, deliver
from test_daemon import until
from ianitores_daemon.config import Settings
from ianitores_daemon.network import Network, command
from ianitores_daemon.supervisor import Supervisor


@unittest.skipUnless(os.getenv("IANITORES_TEST_OPENVPN") == "1", "requires Linux TUN and NET_ADMIN")
class RealOpenVPNTests(unittest.IsolatedAsyncioTestCase):
    async def test_dual_ca_and_crl_files_start_real_openvpn(self):
        from fixtures import bundle
        from ianitores_daemon.openvpn import materialize
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runtime = root / 'run'
            runtime.mkdir(mode=0o700)
            old, new = PKI(), PKI('Replacement test CA')
            material = old.material()
            material['ca_cert'] += new.pem(new.ca)
            material['crl'] += new.crl()
            ident = str(uuid4())
            body = desired(material)
            files = bundle(ident, body, runtime)['files']
            config = materialize(files, root / 'vpn')
            process = await asyncio.create_subprocess_exec('/usr/sbin/openvpn', '--config', str(config),
                cwd=str(config.parent), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            output = bytearray()
            async def ready():
                while chunk := await process.stdout.read(4096):
                    output.extend(chunk)
                    if b'Initialization Sequence Completed' in output:
                        return True
                return False
            try:
                valid = await asyncio.wait_for(ready(), 10)
                if not valid:
                    # Closed, generated fixture: diagnostic lines contain no peer
                    # data or PEM contents, and are useful for package behavior.
                    lines = [line for line in output.decode(errors='replace').splitlines()
                             if any(word in line for word in ('error', 'Error', 'ERROR', 'Cannot'))]
                    self.fail('Dual trust OpenVPN initialization failed: ' + str(lines))
            finally:
                if process.returncode is None:
                    process.terminate()
                await process.communicate()

    async def test_two_instances_stop_independently(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "run").mkdir(mode=0o700)
            settings = Settings(root / "state", root / "run", "127.0.0.1", 0, "", "", "", "", frozenset(range(1194, 1204)))
            network = Network()
            await network.discover()
            supervisor = Supervisor(settings, network)
            first, second = str(uuid4()), str(uuid4())
            a = desired(PKI().material())
            b = desired(PKI().material(), port=1195, subnet="10.89.0.0/24")
            try:
                await deliver(supervisor, first, a)
                await deliver(supervisor, second, b)
                supervisor.task = asyncio.create_task(supervisor.run())
                await until(lambda: all(supervisor.status(i)["observed_state"] == "running" for i in (first, second)), 25)
                other_process = supervisor.instances[second].process
                await deliver(supervisor, first, {"revision": 2, "desired_state": "deleted"})
                await until(lambda: supervisor.status(first)["applied_revision"] == 2)
                self.assertIs(supervisor.instances[second].process, other_process)
                self.assertIsNone(other_process.returncode)
                self.assertFalse(network.rules[first])
                self.assertTrue(network.rules[second])
                self.assertFalse((settings.work / first).exists())
            finally:
                await supervisor.close()
            self.assertFalse(any(network.rules.values()))

    async def test_handshake_recovery_revocation_redelivery_and_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runtime = root / "run"
            runtime.mkdir(mode=0o700)
            settings = Settings(root / "state", runtime, "127.0.0.1", 0, "", "", "", "", frozenset(range(1194, 1204)))
            network = Network()
            await network.discover()
            supervisor = Supervisor(settings, network)
            ident = str(uuid4())
            authority = PKI()
            body = desired(authority.material())
            client_cert, client_key = authority.issue("test-device")
            for name, content in (("ca.crt", authority.pem(authority.ca)), ("client.crt", authority.pem(client_cert)),
                                  ("client.key", authority.private(client_key))):
                (root / name).write_text(content)
            client_args = ("/usr/sbin/openvpn", "--client", "--proto", "udp4", "--remote", "127.0.0.1", "1194",
                           "--dev", "testclient", "--dev-type", "tun", "--ifconfig-noexec", "--route-noexec", "--route-nopull",
                           "--ca", str(root / "ca.crt"), "--cert", str(root / "client.crt"), "--key", str(root / "client.key"),
                           "--remote-cert-tls", "server", "--disable-dco", "--verb", "3", "--connect-retry", "1", "1")
            async def client_connect(expect_success=True):
                proc = await asyncio.create_subprocess_exec(*client_args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
                output = bytearray()
                async def watch():
                    while chunk := await proc.stdout.read(4096):
                        output.extend(chunk)
                        if b"Initialization Sequence Completed" in output:
                            return True
                        if b"certificate revoked" in output:
                            return False
                    return False
                try:
                    if expect_success:
                        self.assertTrue(await asyncio.wait_for(watch(), 15), "Real client failed to initialize")
                    else:
                        with self.assertRaises(asyncio.TimeoutError):
                            # The server rejects the revoked leaf; client never initializes.
                            await asyncio.wait_for(watch(), 5)
                        self.assertNotIn(b"Initialization Sequence Completed", output)
                finally:
                    if proc.returncode is None:
                        proc.terminate()
                    await proc.communicate()

            try:
                await deliver(supervisor, ident, body)
                supervisor.task = asyncio.create_task(supervisor.run())
                await until(lambda: supervisor.status(ident)["observed_state"] == "running", 25)
                self.assertEqual(supervisor.status(ident)["applied_revision"], 1)
                await client_connect()
                process = supervisor.instances[ident].process
                process.send_signal(signal.SIGKILL)
                await until(lambda: supervisor.instances[ident].process is not None and
                            supervisor.instances[ident].process is not process and supervisor.status(ident)["observed_state"] == "running", 15)
                await supervisor.close()
                supervisor = Supervisor(settings, network)
                await supervisor.restore()
                supervisor.task = asyncio.create_task(supervisor.run())
                self.assertTrue(supervisor.desired[ident] == body)
                await until(lambda: supervisor.status(ident)["observed_state"] == "running", 25)
                await client_connect()
                updated = copy.deepcopy(body)
                updated["revision"] = 2
                updated["config"]["pki"]["crl"] = authority.crl([client_cert.serial_number])
                await deliver(supervisor, ident, updated)
                await until(lambda: supervisor.status(ident)["applied_revision"] == 2, 25)
                await client_connect(expect_success=False)
                await deliver(supervisor, ident, {**updated, "revision": 3, "desired_state": "stopped"})
                await until(lambda: supervisor.status(ident)["applied_revision"] == 3)
                self.assertIsNone(supervisor.instances[ident].process)
            finally:
                await supervisor.close()
            self.assertFalse(any(network.rules.values()))
            self.assertNotIn(b"iv" + ident.replace("-", "").encode()[:12], await command("/usr/sbin/iptables", "-S"))
