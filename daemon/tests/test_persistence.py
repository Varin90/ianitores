"""Durable acceptance, cross-boot fences and fail-closed recovery."""

import copy
import errno
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from fixtures import PKI, desired, deliver, bundle
from test_daemon import FakeNetwork
from ianitores_daemon.config import Settings, Conflict, Invalid
from ianitores_daemon.network import Network
from ianitores_daemon.supervisor import Supervisor


class PersistenceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.settings = Settings(root / 'work', root / 'run', '', 0, '', '', '', 'owner', frozenset(range(1194, 1204)),
                                 peer_token='unique-owner', state=root / 'saved')
        self.settings.runtime.mkdir()
        self.supervisor = Supervisor(self.settings, FakeNetwork())
        self.ident = str(uuid4())
        self.ca = PKI()
        self.body = desired(self.ca.material())

    async def asyncTearDown(self):
        await self.supervisor.close()
        self.temp.cleanup()

    async def test_revocation_is_durable_owner_bound_and_prevents_delivery(self):
        from dataclasses import replace
        await deliver(self.supervisor, self.ident, self.body)
        self.assertEqual(await self.supervisor.revoke(2), {'revoked': True, 'generation': 2})
        self.assertEqual(await self.supervisor.revoke(2), {'revoked': True, 'generation': 2})
        with self.assertRaises(Invalid):
            await deliver(self.supervisor, self.ident, {**self.body, 'revision': 2})
        restored = Supervisor(self.settings, FakeNetwork())
        await restored.restore()
        self.assertTrue(restored.revoked)
        self.assertEqual(restored.generation, 2)
        with self.assertRaises(ValueError):
            Supervisor(replace(self.settings, peer_token='another-owner'), FakeNetwork())
        await restored.close()

    async def test_revocation_storage_failure_stops_without_ack(self):
        await deliver(self.supervisor, self.ident, self.body)
        with patch('ianitores_daemon.supervisor.atomic_write', side_effect=OSError('full')):
            with self.assertRaises(Invalid):
                await self.supervisor.revoke(2)
        self.assertTrue(self.supervisor.revoked)
        self.assertTrue(self.supervisor.closing)

    async def test_restore_intent_retry_and_security_history(self):
        body = copy.deepcopy(self.body)
        body['config']['pki']['crl'] = self.ca.crl([123])
        await deliver(self.supervisor, self.ident, body)
        deleted = str(uuid4())
        await deliver(self.supervisor, deleted, {'revision': 1, 'desired_state': 'deleted'})
        old_boot, seq = self.supervisor.boot_id, self.supervisor.sequence
        await self.supervisor.close()
        restored = Supervisor(self.settings, FakeNetwork())
        await restored.restore()
        self.assertNotEqual(restored.boot_id, old_boot)
        self.assertEqual(restored.sequence, seq)
        self.assertTrue(restored.desired[self.ident] == body)
        self.assertEqual(restored.desired[deleted]['desired_state'], 'deleted')
        self.assertIsNone(restored.status(self.ident)['applied_revision'])
        record = restored.store.load()
        self.assertFalse(await restored.accept_snapshot({**record, 'boot_id': restored.boot_id}))
        with self.assertRaises(Conflict):
            await restored.accept_snapshot({**record, 'boot_id': old_boot})
        with self.assertRaises(Invalid):
            await deliver(restored, self.ident, {**self.body, 'revision': 2})
        await restored.close()

    async def test_failed_write_never_acknowledges_partial_state(self):
        await deliver(self.supervisor, self.ident, self.body)
        before = self.supervisor.store.load()
        with patch('ianitores_daemon.state.atomic_write', side_effect=OSError(errno.ENOSPC, 'full')):
            with self.assertRaises(Invalid):
                await deliver(self.supervisor, self.ident, {**self.body, 'revision': 2, 'desired_state': 'stopped'})
        self.assertTrue(self.supervisor.closing)
        self.assertTrue(self.supervisor.store.load() == before)
        restored = Supervisor(self.settings, FakeNetwork())
        await restored.restore()
        self.assertEqual(restored.desired[self.ident]['revision'], 1)
        await restored.close()

    async def test_corruption_missing_generation_and_foreign_owner_fail_closed(self):
        from dataclasses import replace
        await deliver(self.supervisor, self.ident, self.body)
        foreign = Supervisor(replace(self.settings, peer_token='another-owner'), FakeNetwork())
        with self.assertRaises(ValueError):
            await foreign.restore()
        target = self.settings.state / 'snapshot.json'
        record = json.loads(target.read_text())
        record['snapshot']['sequence'] += 1
        target.write_text(json.dumps(record))
        with self.assertRaises(ValueError):
            await Supervisor(self.settings, FakeNetwork()).restore()
        target.unlink()
        with self.assertRaises(ValueError):
            await Supervisor(self.settings, FakeNetwork()).restore()

    async def test_failure_after_publish_stops_without_ack_and_recovers_whole_generation(self):
        from ianitores_daemon.state import atomic_write
        await deliver(self.supervisor, self.ident, self.body)
        def published_then_failed(*args, **kwargs):
            atomic_write(*args, **kwargs)
            raise OSError(errno.EIO, 'directory fsync failed after rename')
        with patch('ianitores_daemon.state.atomic_write', side_effect=published_then_failed):
            with self.assertRaises(Invalid):
                await deliver(self.supervisor, self.ident, {**self.body, 'revision': 2, 'desired_state': 'stopped'})
        self.assertTrue(self.supervisor.closing)
        self.assertEqual(self.supervisor.desired[self.ident]['revision'], 1)
        recovered = Supervisor(self.settings, FakeNetwork())
        await recovered.restore()
        self.assertEqual(recovered.desired[self.ident]['revision'], 2)
        self.assertEqual(recovered.desired[self.ident]['desired_state'], 'stopped')
    async def test_attached_routes_require_opt_in_pool_overlap_always_rejected(self):
        from ipaddress import ip_network
        network = Network()
        network.protected = [ip_network('172.21.0.0/16')]
        c = copy.deepcopy(self.body['config'])
        c['allowed_destinations'] = ['172.21.0.0/24']
        with self.assertRaises(Invalid) as error:
            network.validate(c)
        self.assertEqual(error.exception.code, 'attached_network_routing_disabled')
        c['allow_attached_network_routing'] = True
        network.validate(c)
        c['subnet'] = '172.21.100.0/24'
        with self.assertRaises(Invalid) as error:
            network.validate(c)
        self.assertEqual(error.exception.code, 'subnet_overlap')

    async def test_restored_network_conflict_is_observed_without_losing_history(self):
        from ipaddress import ip_network
        await deliver(self.supervisor, self.ident, self.body)
        network = Network()
        network.protected = [ip_network('10.88.0.0/24')]
        restored = Supervisor(self.settings, network)
        await restored.restore()
        with patch.object(network, 'remove', return_value=None):
            await restored.reconcile(self.ident, restored.desired[self.ident])
        self.assertEqual(restored.status(self.ident)['observed_state'], 'failed')
        self.assertIsNone(restored.instances[self.ident].process)
