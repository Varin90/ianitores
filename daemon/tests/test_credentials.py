import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch, AsyncMock, MagicMock
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from fixtures import PKI
from test_daemon import FakeNetwork
from ianitores_daemon.config import Settings, Conflict, Invalid
from ianitores_daemon.credentials import Credentials, fingerprint
from ianitores_daemon.supervisor import Supervisor
from ianitores_daemon.state import canonical
from ianitores_daemon import pki


class CredentialTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.old = PKI()
        self.cert, self.key = self.old.issue('daemon', server=True)
        self.client, _ = self.old.issue('ianitores-webapp')
        self.old_crl = self.old.crl()
        self.owner = {'daemon_id': str(uuid4()), 'cert': self.old.pem(self.cert), 'key': self.old.private(self.key),
            'ca': self.old.pem(self.old.ca), 'webapp_ca': self.old.pem(self.old.ca),
            'webapp_url': 'https://manager.invalid:8443', 'client_id': 'ianitores-webapp', 'token': 'unique-test-peer'}
        self.settings = Settings(self.path / 'work', self.path / 'run', '127.0.0.1', 9443,
            str(self.path / 'server.crt'), str(self.path / 'server.key'), str(self.path / 'control-ca.crt'),
            'ianitores-webapp', frozenset({1194}), peer_token=self.owner['token'], state=self.path / 'snapshots')
        self.supervisor = Supervisor(self.settings, FakeNetwork())
        self.manager = Credentials(self.owner, self.supervisor, self.path / 'identity.json')
        self.controller = str(uuid4())

    def body(self, revision=1, **overrides):
        value = {'revision': revision, 'controller_id': self.controller, 'daemon_id': self.owner['daemon_id'],
            'cert': self.owner['cert'], 'key': self.owner['key'], 'control_ca': self.owner['ca'],
            'control_crl': self.old_crl, 'webapp_ca': self.owner['webapp_ca'],
            'webapp_url': self.owner['webapp_url'], 'webapp_fingerprint': fingerprint(self.cert),
            'trust_deadline': None, 'retiring_control': [], 'retiring_browser': [], 'instances': {}, **overrides}
        value['digest'] = hashlib.sha256(canonical(value)).hexdigest()
        return {'boot_id': self.supervisor.boot_id, 'credentials': value}

    async def test_complete_generation_is_durable_before_receipt_and_retry_is_idempotent(self):
        body = self.body()
        report = await self.manager.accept(body)
        saved = json.loads((self.path / 'identity.json').read_text())
        self.assertEqual(saved['lifecycle']['digest'], report['digest'])
        self.assertEqual((self.path / 'identity.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(await self.manager.accept(body), report)
        restarted = Credentials(saved, self.supervisor, self.path / 'identity.json')
        self.assertEqual(restarted.report()['revision'], 1)
        self.assertEqual(restarted.report()['digest'], body['credentials']['digest'])
        self.assertTrue(restarted.tls().verify_flags & ssl.VERIFY_CRL_CHECK_LEAF)

    async def test_changed_retry_old_boot_and_old_revision_never_replace_identity(self):
        await self.manager.accept(self.body())
        with self.assertRaises((Conflict, ValueError)):
            await self.manager.accept(self.body(1, trust_deadline=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()))
        body = self.body(2)
        body['boot_id'] = str(uuid4())
        with self.assertRaises(Conflict):
            await self.manager.accept(body)
        await self.manager.accept(self.body(2))
        with self.assertRaises(Conflict):
            await self.manager.accept(self.body(1))
        self.assertEqual(self.manager.report()['revision'], 2)

    async def test_failed_storage_stops_and_does_not_ack_or_reopen_bootstrap(self):
        with patch('ianitores_daemon.credentials.atomic_write', side_effect=OSError('private failure')):
            with self.assertRaises(Invalid):
                await self.manager.accept(self.body())
        self.assertTrue(self.supervisor.closing)
        self.assertEqual(self.manager.report()['revision'], 0)
        self.assertEqual(self.owner['token'], 'unique-test-peer')

    async def test_revocation_applies_to_already_connected_peer_and_never_regresses(self):
        await self.manager.accept(self.body())
        der = self.client.public_bytes(serialization.Encoding.DER)
        self.assertTrue(self.manager.peer_allowed(der))
        revoked = self.old.crl([self.client.serial_number])
        await self.manager.accept(self.body(2, control_crl=revoked))
        self.assertFalse(self.manager.peer_allowed(der))
        with self.assertRaises(ValueError):
            await self.manager.accept(self.body(3, control_crl=self.old_crl))

    async def test_retiring_control_trust_is_removed_at_deadline_even_offline(self):
        await self.manager.accept(self.body())
        new = PKI()
        cert, key = new.issue('daemon', server=True)
        client, _ = new.issue('ianitores-webapp')
        deadline = datetime.now(timezone.utc) + timedelta(seconds=10)
        await self.manager.accept(self.body(2, cert=new.pem(cert), key=new.private(key),
            control_ca=new.pem(new.ca) + self.old.pem(self.old.ca), control_crl=new.crl() + self.old_crl,
            retiring_control=[fingerprint(self.old.ca)], trust_deadline=deadline.isoformat()))
        old_der = self.client.public_bytes(serialization.Encoding.DER)
        self.assertTrue(self.manager.peer_allowed(old_der))
        with patch('ianitores_daemon.credentials.datetime') as clock:
            clock.now.return_value = deadline + timedelta(seconds=1)
            clock.fromisoformat.side_effect = datetime.fromisoformat
            self.assertFalse(self.manager.peer_allowed(old_der))
            self.assertTrue(self.manager.peer_allowed(client.public_bytes(serialization.Encoding.DER)))
            self.assertEqual(len(self.manager.tls().get_ca_certs()), 1)

    async def test_origin_change_checks_actual_key_before_request_or_commit(self):
        value = self.body(webapp_url='https://replacement.invalid:8443')['credentials']
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        writer.get_extra_info.return_value.getpeercert.return_value = b'wrong endpoint certificate'
        with patch('asyncio.open_connection', AsyncMock(return_value=(AsyncMock(), writer))):
            with self.assertRaises(ValueError):
                await self.manager.accept({'boot_id': self.supervisor.boot_id, 'credentials': value})
        writer.write.assert_not_called()
        self.assertEqual(self.owner['webapp_url'], 'https://manager.invalid:8443')
        self.assertFalse((self.path / 'identity.json').exists())

    def test_vpn_ca_change_requires_explicit_persisted_trust_approval(self):
        old = self.old.material()
        new = PKI('Replacement VPN CA')
        material = new.material()
        with self.assertRaises(Invalid):
            pki.check(material, old)
        pki.check(material, old, allowed={fingerprint(new.ca)})
        dual = {**material, 'ca_cert': material['ca_cert'] + old['ca_cert'], 'crl': material['crl'] + old['crl']}
        pki.check(dual, old, allowed={fingerprint(new.ca), fingerprint(self.old.ca)})
        with self.assertRaises(Invalid):
            pki.check(dual, old, allowed={fingerprint(new.ca)})
