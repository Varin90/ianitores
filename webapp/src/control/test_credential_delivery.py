"""Rollout state, live-fingerprint fencing, acknowledgement and crash boundaries."""
import copy
from datetime import timedelta
from pathlib import Path
import tempfile
from unittest.mock import patch
from uuid import uuid4

from django.db import connection
from django.test import TestCase
from django.utils import timezone
from django.core.exceptions import ValidationError
from django.test import RequestFactory
from django.http import HttpResponse
from cryptography import x509

from . import test_ca_management as fixtures
from . import credential_delivery as delivery, credential_runtime as runtime
from .credential_lifecycle import control_job
from .crypto import decrypt
from .models import Daemon, CredentialGeneration, CredentialRollout, CredentialParticipant, Instance


class RolloutTests(TestCase):
    setUpTestData = fixtures.CAManagementTests.__dict__['setUpTestData']
    create_instance = fixtures.CAManagementTests.create_instance
    credential = fixtures.CAManagementTests.credential
    action = fixtures.CAManagementTests.action
    device = fixtures.CAManagementTests.device

    def setUp(self):
        fixtures.CAManagementTests.setUp(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.enterContext(patch.object(runtime, 'RUNTIME', Path(self.temp.name)))
        delivery.initialize_runtime()
        node = Daemon.objects.first()
        # A real issued pair, followed by fixture confirmation (transport is
        # independently exercised by the live Docker suite).
        import os
        from .test_credentials import secret
        token = secret()
        with patch.dict(os.environ, {'IANITORES_INIT_TOKEN': token}):
            response = self.client.post('/api/enroll/', {'daemon_id': str(node.pk),
                'enrollment_id': str(uuid4()), 'boot_id': str(uuid4())}, content_type='application/json',
                secure=True, HTTP_AUTHORIZATION='Bearer ' + token)
        self.assertEqual(response.status_code, 200)
        node.refresh_from_db()
        node.provisioned = True
        node.save()
        self.node = node
        identity = decrypt(node.encrypted_identity)
        self.live = {'boot_id': str(node.boot_id), 'trust_generation': 1, 'credentials': {
            'revision': 0, 'digest': '', 'server_fingerprint': delivery.fingerprint(identity['cert'])}}
        self.actual_fingerprint = self.live['credentials']['server_fingerprint']
        self.reload = True
        parent = self
        class Peer:
            def __init__(self, daemon, **kwargs):
                self.daemon, self.peer_fingerprint = daemon, None
            def request(self, path, body=None):
                if any(not getattr(block, '_from_testcase', False) for block in connection.atomic_blocks):
                    raise AssertionError('Network under database lock')
                if path == '/v2/credentials':
                    value = body['credentials']
                    parent.live['credentials'] = {'revision': value['revision'], 'digest': value['digest'],
                        'server_fingerprint': delivery.fingerprint(value['cert'])}
                    parent.live['trust_generation'] = value['revision'] + 1
                    if parent.reload:
                        parent.actual_fingerprint = delivery.fingerprint(value['cert'])
                self.peer_fingerprint = parent.actual_fingerprint
                return copy.deepcopy(parent.live)
        self.enterContext(patch('control.controller.Transport', Peer))
        self.enterContext(patch.object(runtime, 'reload_browser', side_effect=lambda values: runtime.export(self.root, values)))
        self.enterContext(patch.object(runtime, 'verify_browser'))

    def pump(self, job, limit=20):
        for _ in range(limit):
            delivery.advance_local()
            delivery.sync_daemon(self.node.pk)
            for instance in Instance.objects.all():
                Instance.objects.filter(pk=instance.pk).update(applied_revision=instance.revision,
                    observed_state=instance.desired_state, observed_at=timezone.now())
            job.refresh_from_db()
            if job.state == 'complete':
                return True
        return False

    def test_control_ca_all_phases_complete_without_changing_owner_token(self):
        before = decrypt(self.node.encrypted_identity)['token']
        job = self.action(self.credential('ca', 'control'), 'rotate-key')
        self.assertTrue(self.pump(job))
        self.node.refresh_from_db()
        self.assertTrue(decrypt(self.node.encrypted_identity)['token'] == before)
        self.assertEqual(job.rollout.phase, 'complete')
        self.assertEqual(job.credential.active_id, job.target_id)
        self.assertEqual(len(x509.load_pem_x509_certificates(runtime.load()['control_trust'].encode())), 1)
        self.assertGreater(self.node.credential_revision, 1)
        job.credential.refresh_from_db()
        self.assertIsNotNone(job.credential.observed_at)

    def test_unissued_registration_does_not_block_control_ca_rotation(self):
        Daemon.objects.create(name='Not enrolled', origin='https://unused:9443')
        job = self.action(self.credential('ca', 'control'), 'rotate-key')
        self.assertEqual(job.participants.filter(consumer__startswith='daemon:').count(), 1)
        self.assertTrue(self.pump(job))

    def test_metadata_claim_without_actual_socket_replacement_does_not_activate(self):
        job = self.action(self.credential('daemon', 'control'), 'rotate-key')
        self.reload = False
        delivery.advance_local()
        with self.assertRaises(ValueError):
            delivery.sync_daemon(self.node.pk)
        self.node.refresh_from_db()
        self.assertIsNotNone(self.node.encrypted_credential_pending)
        self.assertEqual(self.node.credential_revision, 0)
        self.assertEqual(job.credential.active_id, None)

    def test_lost_receipt_retry_reuses_committed_digest_and_revision(self):
        job = self.action(self.credential('daemon', 'control'), 'renew')
        delivery.advance_local()
        pending = delivery._pending_for(self.node.pk)
        value = pending['body']['credentials']
        self.live['credentials'] = {'revision': value['revision'], 'digest': value['digest'],
                                   'server_fingerprint': delivery.fingerprint(value['cert'])}
        self.actual_fingerprint = self.live['credentials']['server_fingerprint']
        count = CredentialGeneration.objects.count()
        delivery.sync_daemon(self.node.pk)
        self.node.refresh_from_db()
        self.assertIsNone(self.node.encrypted_credential_pending)
        self.assertEqual(self.node.credential_revision, value['revision'])
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_browser_ca_waits_for_exact_operator_trust_ack(self):
        ca = self.credential('ca')
        job = self.action(ca, 'rotate-key')
        self.assertFalse(self.pump(job, limit=3))
        self.assertEqual(job.rollout.phase, 'trust')
        with self.assertRaises(Exception):
            control_job(self.admin, job.pk, 'trust-installed', fingerprint='wrong')
        control_job(self.admin, job.pk, 'trust-installed', fingerprint=job.target.metadata['fingerprint_sha256'])
        self.assertTrue(self.pump(job))

    def test_vpn_ca_waits_for_device_report_and_daemon_application(self):
        instance, user, device = self.device()
        ca = self.credential('ca', 'instance')
        job = self.action(ca, 'rotate-key')
        self.assertFalse(self.pump(job, limit=3))
        self.assertEqual(job.rollout.phase, 'trust')
        child = job.children.get(credential__purpose='vpn-device')
        CredentialParticipant.objects.filter(job=child, consumer='device:' + str(device.pk)).update(
            state='installation-reported', confirmed=child.target, acknowledged_at=timezone.now())
        self.assertTrue(self.pump(job))
        device.refresh_from_db()
        self.assertEqual(device.serial, child.target.metadata['serial'])
        self.assertEqual(job.credential.active_id, job.target_id)
        self.assertIsNotNone(CredentialGeneration.objects.get(pk=child.base_id).revoked_at)

    def test_runtime_export_switches_complete_generation_and_keeps_private_modes(self):
        credentials = runtime.load()
        before = runtime.export(self.root, credentials)
        job = self.action(self.credential('browser'))
        credentials['browser'] = runtime.pair(job.target)
        after = runtime.export(self.root, credentials)
        self.assertNotEqual(before, after)
        self.assertTrue((runtime.RUNTIME / 'current').is_symlink())
        for name in ('browser.crt', 'browser.key', 'controller.crt', 'controller.key', 'data.key'):
            self.assertEqual((runtime.RUNTIME / name).stat().st_mode & 0o777, 0o600)
        self.assertTrue((runtime.RUNTIME / 'browser.crt').read_text() == credentials['browser']['cert'])

    def test_expired_rollout_is_visible_and_never_activates_old_trust(self):
        job = self.action(self.credential('ca'), 'rotate-key')
        job.deadline = timezone.now() - timedelta(seconds=1)
        job.save(update_fields=['deadline'])
        delivery.advance_local()
        job.refresh_from_db()
        self.assertEqual(job.error_code, 'rollout_deadline')
        self.assertIsNone(job.credential.active_id)

    def test_same_key_ca_refresh_distributes_new_pin_without_duplicate_issuer(self):
        job = self.action(self.credential('ca', 'control'), 'renew')
        self.assertNotEqual(job.base.metadata['fingerprint_sha256'], job.target.metadata['fingerprint_sha256'])
        self.assertEqual(x509.load_pem_x509_certificate(job.base.public_pem.encode()).public_key(),
                         x509.load_pem_x509_certificate(job.target.public_pem.encode()).public_key())
        self.assertEqual(len(x509.load_pem_x509_certificates(delivery._trust(job, 'trust').encode())), 1)
        self.assertTrue(self.pump(job))

    def test_explicit_recovery_removes_overlap_and_supersedes_pending_revision(self):
        job = self.action(self.credential('ca', 'control'), 'rotate-key')
        delivery.advance_local()
        pending = delivery._pending_for(self.node.pk)
        job.deadline = timezone.now() - timedelta(seconds=1)
        job.save(update_fields=['deadline'])
        delivery.advance_local()
        recovered = delivery.recover_rollout(job.pk, self.admin)
        self.assertTrue(recovered.emergency)
        self.assertLessEqual(recovered.overlap_until, timezone.now())
        delivery.advance_local()
        replacement = delivery._pending_for(self.node.pk)
        self.assertGreater(replacement['body']['credentials']['revision'], pending['body']['credentials']['revision'])
        self.assertEqual(replacement['body']['credentials']['control_ca'], job.target.public_pem)
        self.assertTrue(self.pump(recovered))

    def test_compromised_control_ca_replaces_trust_without_normal_overlap(self):
        job = self.action(self.credential('ca', 'control'), 'compromise')
        self.assertEqual(delivery._trust(job, 'trust'), job.target.public_pem)
        self.assertTrue(self.pump(job))
        job.base.refresh_from_db()
        self.assertIsNotNone(job.base.revoked_at)
        job.credential.authority.refresh_from_db()
        self.assertIsNone(job.credential.authority.blocked_at)

    def test_failed_runtime_write_preserves_previous_complete_export(self):
        credentials = runtime.load()
        runtime.export(self.root, credentials)
        previous = (runtime.RUNTIME / 'current').readlink()
        job = self.action(self.credential('browser'))
        credentials['browser'] = runtime.pair(job.target)
        with patch.object(runtime.os, 'fsync', side_effect=OSError('simulated storage failure')):
            with self.assertRaises(OSError):
                runtime.export(self.root, credentials)
        self.assertEqual((runtime.RUNTIME / 'current').readlink(), previous)
        self.assertFalse(list(runtime.RUNTIME.glob('pending-*')))
        runtime.export(self.root, credentials)
        runtime.prune()
        self.assertEqual(len(list(runtime.RUNTIME.glob('generation-*'))), 1)

    def test_failed_browser_reload_never_confirms_activation(self):
        job = self.action(self.credential('browser'))
        with patch.object(runtime, 'reload_browser', side_effect=OSError('reload failed')):
            delivery.advance_local()
        job.refresh_from_db()
        self.assertEqual(job.error_code, 'activation_failed')
        self.assertIsNone(job.credential.active_id)
        self.assertFalse(job.participants.filter(consumer='webapp:https', state='confirmed').exists())
        self.assertTrue(self.pump(job))

    def test_boot_change_reuses_saved_credential_payload(self):
        job = self.action(self.credential('daemon', 'control'), 'renew')
        delivery.advance_local()
        before = delivery._pending_for(self.node.pk)
        self.node.boot_id = uuid4()
        self.node.save(update_fields=['boot_id'])
        after = delivery._pending_for(self.node.pk)
        self.assertEqual(before['body']['credentials'], after['body']['credentials'])
        self.assertNotEqual(before['body']['boot_id'], after['body']['boot_id'])
        self.live['boot_id'] = str(self.node.boot_id)
        self.assertTrue(self.pump(job))

    def test_approved_host_requires_signed_live_generation(self):
        from .middleware import ApprovedBrowserHosts
        middleware = ApprovedBrowserHosts(lambda request: HttpResponse('ok'))
        request = lambda name: RequestFactory().get('/', HTTP_HOST=name)
        self.assertEqual(middleware(request('attacker.invalid')).status_code, 400)
        ca = self.credential('ca')
        from .credential_inventory import configure
        from .credential_policy import POLICY_FIELDS
        policy = ca.authority.policy
        from .crypto import encrypt
        identity = decrypt(self.node.encrypted_identity)
        identity['management_url'] = 'https://localhost:8443'
        self.node.encrypted_identity = encrypt(identity)
        self.node.save(update_fields=['encrypted_identity'])
        configure(self.admin, ca.authority_id, {**{f: getattr(policy, f) for f in POLICY_FIELDS},
            'approved_sans': [*policy.approved_sans, 'new-manager.example.test']}, policy.revision)
        ca.refresh_from_db()
        job = self.action(ca, 'rotate-key')
        leaf = job.children.get(credential__purpose='browser').target
        # Use a signed SAN absent from installation's static host list.
        with self.settings(INSTALLATION_HOSTS=[], ALLOWED_HOSTS=['*']):
            name = 'new-manager.example.test'
            self.assertIn(name, leaf.metadata['sans'])
            self.assertEqual(middleware(request(name)).status_code, 200)
            control_job(self.admin, job.pk, 'cancel')
            self.assertEqual(middleware(request(name)).status_code, 400)
            self.assertEqual(middleware(request('attacker.invalid')).status_code, 400)

    def test_origin_change_rejects_unknown_daemon_and_unsafe_origin(self):
        job = self.action(self.credential('ca'), 'rotate-key')
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'management-origin', daemon_id='invalid', origin='https://localhost')
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'management-origin', daemon_id=self.node.pk, origin='https://user:pass@localhost')

    def test_expired_target_recovery_issues_fresh_material_without_restoring_old_trust(self):
        job = self.action(self.credential('ca', 'control'), 'rotate-key')
        old_target = job.target_id
        future = timezone.now() + timedelta(days=4000)
        with patch('django.utils.timezone.now', return_value=future):
            recovered = delivery.recover_rollout(job.pk, self.admin)
        self.assertNotEqual(recovered.target_id, old_target)
        self.assertEqual(delivery._trust(recovered, 'switch'), recovered.target.public_pem)
        self.assertEqual(recovered.target.state, 'staged')

    def test_instance_retirement_requires_observed_stop_and_preserves_history(self):
        self.create_instance()
        job = self.action(self.credential('ca', 'instance'), 'retire')
        delivery.advance_local()
        instance = Instance.objects.get()
        self.assertEqual(instance.desired_state, 'stopped')
        self.assertTrue(self.pump(job))
        instance.refresh_from_db()
        self.assertEqual(instance.observed_state, 'stopped')
        job.credential.refresh_from_db()
        self.assertIsNone(job.credential.active_id)
        self.assertTrue(CredentialGeneration.objects.filter(pk=job.base_id).exists())
