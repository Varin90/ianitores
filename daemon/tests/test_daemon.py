import asyncio
import copy
import json
from pathlib import Path
import signal
import ssl
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import aiohttp
from aiohttp import web

from fixtures import PKI, desired, bundle, deliver
from ianitores_daemon import pki
from ianitores_daemon.api import application, strict_json, tls_context
from ianitores_daemon.config import Conflict, Invalid, Settings, validate
from ianitores_daemon.network import Network
from ianitores_daemon.supervisor import Supervisor


class FakeNetwork:
    def validate(self, config):
        pass

    async def install(self, ident, config):
        pass

    async def remove(self, ident):
        pass


async def until(predicate, timeout=8):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.pki = PKI()
        self.body = desired(self.pki.material())

    def test_strict_settings(self):
        validate(self.body, {1194})
        for field, value in (("port", True), ("subnet", "127.0.0.0/24"), ("subnet", "240.0.0.0/24"),
                             ("allowed_destinations", ["0.0.0.0/0"]), ("dns_servers", ["1.1.1.1"]),
                             ("max_clients", 1024), ("raw_config", "script-security 2")):
            candidate = copy.deepcopy(self.body)
            candidate["config"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(Invalid):
                validate(candidate, {1194})
        for raw in ('{"a":1,"a":2}', '{"a":NaN}'):
            with self.assertRaises(Invalid):
                strict_json(raw)

    def test_trust_and_revocation_regression(self):
        original = self.body["config"]["pki"]
        pki.check(original)
        revoked = {**original, "crl": self.pki.crl([123])}
        pki.check(revoked, original)
        for value in ({**original, "crl": self.pki.crl(expired=True)}, original,
                      {**revoked, "server_key": self.pki.private(self.pki.key)}):
            with self.assertRaises(Invalid):
                pki.check(value, revoked)
        with self.assertRaises(Invalid):
            pki.check(PKI().material(), original)

    def test_connected_network_isolation(self):
        network = Network()
        from ipaddress import IPv4Network
        network.protected = [IPv4Network("172.20.0.0/24")]
        body = self.body["config"]
        network.validate(body)
        body["allowed_destinations"] = ["172.20.0.0/16"]
        with self.assertRaises(Invalid):
            network.validate(body)


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.control = PKI()
        self.vpn = PKI()
        self.ident = str(uuid4())
        self.body = desired(self.vpn.material())
        self.settings = Settings(self.root / "state", self.root / "run", "127.0.0.1", 0,
                                 str(self.root / "server.crt"), str(self.root / "server.key"),
                                 str(self.root / "ca.crt"), "ianitores-webapp", frozenset(range(1194, 1204)))
        self.settings.runtime.mkdir()
        cert, key = self.control.issue("localhost", server=True)
        (self.root / "server.crt").write_text(self.control.pem(cert))
        (self.root / "server.key").write_text(self.control.private(key))
        (self.root / "ca.crt").write_text(self.control.pem(self.control.ca))
        self.supervisor = Supervisor(self.settings, FakeNetwork())

    async def asyncTearDown(self):
        await self.supervisor.close()
        self.temp.cleanup()

    def snapshot(self, entries=None, sequence=None):
        return {"boot_id": self.supervisor.boot_id, "controller_id": str(uuid4()) if self.supervisor.controller_id is None else self.supervisor.controller_id,
                "sequence": sequence or self.supervisor.sequence + 1,
                "instances": entries if entries is not None else [bundle(self.ident, self.body, self.settings.runtime)]}

    async def test_atomic_snapshots_sessions_retries_tombstones(self):
        sent = self.snapshot()
        self.assertTrue(await self.supervisor.accept_snapshot(sent))
        self.assertFalse(await self.supervisor.accept_snapshot(sent))
        for changed in ({**sent, "boot_id": str(uuid4()), "sequence": 2},
                        {**sent, "instances": [], "sequence": 2},
                        {**sent, "instances": []}):
            with self.assertRaises(Conflict):
                await self.supervisor.accept_snapshot(changed)
        changed = copy.deepcopy(self.body)
        changed["config"]["max_clients"] = 31
        with self.assertRaises(Conflict):
            await deliver(self.supervisor, self.ident, changed)
        with self.assertRaises(Conflict):
            await deliver(self.supervisor, str(uuid4()), self.body)
        self.assertEqual(len(self.supervisor.desired), 1)
        deleted = {"revision": 2, "desired_state": "deleted"}
        await deliver(self.supervisor, self.ident, deleted)
        with self.assertRaises(Conflict):
            await deliver(self.supervisor, self.ident, {**self.body, "revision": 3})
        restarted = Supervisor(self.settings, FakeNetwork())
        self.assertEqual(restarted.desired, {})
        self.assertNotEqual(restarted.boot_id, self.supervisor.boot_id)
        self.assertFalse((self.settings.work / "desired.json").exists())
        self.assertNotIn("server_key", json.dumps(self.supervisor.report()))

    async def test_bundle_rejects_hash_paths_directives_and_policy_mismatch(self):
        import hashlib
        good = bundle(self.ident, self.body, self.settings.runtime)
        for kind in ("hash", "path", "script", "policy", "duplicate", "key"):
            entry = copy.deepcopy(good)
            if kind == "hash":
                entry["files"]["server.conf"] += "\n"
            elif kind == "path":
                entry["manifest"]["files"][0]["name"] = "../server.conf"
            elif kind == "script":
                entry["files"]["server.conf"] += "up /bin/true\n"
                data = entry["files"]["server.conf"].encode()
                entry["manifest"]["files"][0].update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            elif kind == "policy":
                entry["manifest"]["network_policy"]["port"] = 1195
            elif kind == "duplicate":
                entry["manifest"]["files"][1] = entry["manifest"]["files"][0]
            else:
                entry["files"]["ca.key"] = "forbidden"
            with self.subTest(kind=kind), self.assertRaises(Invalid):
                await self.supervisor.accept_snapshot(self.snapshot([entry]))
            self.assertEqual(self.supervisor.desired, {})

    async def test_expired_sibling_does_not_block_security_updates(self):
        expired = copy.deepcopy(self.body)
        expired["config"]["pki"]["crl"] = self.vpn.crl(expired=True)
        await deliver(self.supervisor, self.ident, expired)
        await self.supervisor.reconcile(self.ident, expired)
        self.assertEqual(self.supervisor.status(self.ident)["observed_state"], "failed")
        self.assertIsNone(self.supervisor.instances[self.ident].process)
        other = desired(PKI().material(), port=1195, subnet="10.89.0.0/24")
        await deliver(self.supervisor, str(uuid4()), other)
        self.assertEqual(len(self.supervisor.desired), 2)

    async def test_process_readiness_crash_recovery_stop_and_revision_retry(self):
        real_spawn = asyncio.create_subprocess_exec

        async def fake_spawn(*args, **kwargs):
            return await real_spawn("/usr/bin/python3", "-u", "-c",
                                    "import time; print('Initialization Sequence Completed'); time.sleep(120)", **kwargs)

        with patch("ianitores_daemon.supervisor.asyncio.create_subprocess_exec", fake_spawn):
            await deliver(self.supervisor, self.ident, self.body)
            self.supervisor.task = asyncio.create_task(self.supervisor.run())
            await until(lambda: self.supervisor.status(self.ident)["observed_state"] == "running")
            first = self.supervisor.instances[self.ident].process
            await deliver(self.supervisor, self.ident, {**self.body, "revision": 2})
            await until(lambda: self.supervisor.status(self.ident)["applied_revision"] == 2)
            self.assertIs(self.supervisor.instances[self.ident].process, first)
            first.send_signal(signal.SIGKILL)
            await until(lambda: self.supervisor.instances[self.ident].process is not None and
                        self.supervisor.instances[self.ident].process is not first and
                        self.supervisor.status(self.ident)["observed_state"] == "running")
            second = self.supervisor.instances[self.ident].process
            restart_id = str(uuid4())
            await deliver(self.supervisor, self.ident, {**self.body, "revision": 3, "restart_id": restart_id})
            await until(lambda: self.supervisor.status(self.ident)["applied_revision"] == 3)
            self.assertIsNotNone(second.returncode)
            third = self.supervisor.instances[self.ident].process
            await deliver(self.supervisor, self.ident, {**self.body, "revision": 4, "restart_id": restart_id})
            await until(lambda: self.supervisor.status(self.ident)["applied_revision"] == 4)
            self.assertIs(self.supervisor.instances[self.ident].process, third)
            await deliver(self.supervisor, self.ident, {**self.body, "revision": 5, "desired_state": "stopped"})
            await until(lambda: self.supervisor.status(self.ident)["applied_revision"] == 5)
            self.assertIsNotNone(third.returncode)
            await asyncio.sleep(1)
            self.assertIsNone(self.supervisor.instances[self.ident].process)

    def client_context(self, name=None, authority=None):
        authority = authority or self.control
        ctx = ssl.create_default_context(cafile=str(self.root / "ca.crt"))
        if name:
            cert, key = authority.issue(name)
            cert_path, key_path = self.root / (name + ".crt"), self.root / (name + ".key")
            cert_path.write_text(authority.pem(cert))
            key_path.write_text(authority.private(key))
            ctx.load_cert_chain(cert_path, key_path)
        return ctx

    async def test_real_mutual_tls_and_http_contract(self):
        runner = web.AppRunner(application(self.supervisor), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls_context(self.settings))
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        url = f"https://localhost:{port}"
        loop = asyncio.get_running_loop()
        previous_handler = loop.get_exception_handler()
        def expected_tls_failure(loop, context):
            if isinstance(context.get("exception"), ssl.SSLError):
                return
            loop.default_exception_handler(context)
        loop.set_exception_handler(expected_tls_failure)
        try:
            for name, authority in ((None, None), ("ianitores-webapp", PKI())):
                async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=self.client_context(name, authority))) as client:
                    with self.assertRaises(aiohttp.ClientError):
                        await client.get(url + "/v2/status")
            async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=self.client_context("wrong-client"))) as client:
                async with client.get(url + "/v2/status") as response:
                    self.assertEqual(response.status, 403)
            async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=self.client_context("ianitores-webapp"))) as client:
                endpoint = url + "/v2/snapshot"
                sent = self.snapshot()
                for expected in (202, 200):
                    async with client.put(endpoint, json=sent) as response:
                        self.assertEqual(response.status, expected)
                        self.assertNotIn("PRIVATE KEY", await response.text())
                async with client.put(endpoint, json={**sent, "sequence": 0}) as response:
                    self.assertEqual(response.status, 422)
                async with client.put(endpoint, json={**sent, "instances": []}) as response:
                    self.assertEqual(response.status, 409)
                async with client.put(endpoint, data=b"x" * (8 * 1024 * 1024 + 1), headers={"Content-Type": "application/json"}) as response:
                    self.assertEqual(response.status, 413)
                async with client.get(url + "/v2/status") as response:
                    self.assertEqual(response.status, 200)
        finally:
            await runner.cleanup()
            loop.set_exception_handler(previous_handler)


if __name__ == "__main__":
    unittest.main()
