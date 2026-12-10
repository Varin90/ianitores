"""Credential inventory persistence, public metadata, policy and schema safety."""
from datetime import datetime, timedelta
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import deployment_pki, services
from .credential_inventory import synchronize, configure, lifetime_status
from .credential_policy import POLICY_FIELDS
from .credential_store import initialize
from .crypto import decrypt
from .forms import InstanceForm
from .models import (Installation, CertificateAuthority, CredentialPolicy, CredentialGeneration,
                     ManagedCredential, CredentialJob, CredentialParticipant, VPNUser, VPNGroup, AuditEvent)
from .test_credentials import secret
from .tests import input_data


class CredentialInventoryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.root, cls.credentials = initialize(secret(), lambda: deployment_pki.initial_credentials('localhost'))
        synchronize(cls.root, cls.credentials)
        cls.admin = get_user_model().objects.create_superuser('ca-admin', password='test-password')
        cls.viewer = get_user_model().objects.create_user('ca-viewer')
        cls.operator = get_user_model().objects.create_user('ca-operator')
        cls.operator.groups.add(Group.objects.get_or_create(name='Operators')[0])

    def setUp(self):
        self.enterContext(override_settings(DATA_KEY=self.root))

    def values(self, policy, **overrides):
        return {**{f: getattr(policy, f) for f in POLICY_FIELDS}, **overrides}

    def create_instance(self):
        form = InstanceForm(input_data())
        self.assertTrue(form.is_valid(), form.errors)
        return services.save_instance(self.admin, form.cleaned_data)

    def test_backfill_is_idempotent_encrypted_and_preserves_original_vault(self):
        vault = Installation.objects.get()
        original = bytes(vault.encrypted_credentials)
        ids = list(CredentialGeneration.objects.values_list('pk', flat=True))
        synchronize()
        vault.refresh_from_db()
        self.assertTrue(bytes(vault.encrypted_credentials) == original)
        self.assertEqual(list(CredentialGeneration.objects.values_list('pk', flat=True)), ids)
        self.assertEqual(CertificateAuthority.objects.count(), 2)
        self.assertEqual(ManagedCredential.objects.count(), 4)
        ca = CertificateAuthority.objects.get(scope='browser').credentials.get(purpose='ca').desired
        self.assertTrue(decrypt(ca.encrypted_private)['key'] == self.credentials['browser_ca']['ca_key'])
        self.assertNotIn(b'PRIVATE KEY', bytes(ca.encrypted_private))
        self.assertFalse(ManagedCredential.objects.exclude(active=None).exists())

    def test_metadata_uses_signed_dates_and_threshold_not_current_policy(self):
        authority = CertificateAuthority.objects.get(scope='browser')
        generation = authority.credentials.get(purpose='browser').desired
        metadata = generation.metadata.copy()
        start, end = (datetime.fromisoformat(metadata[k]) for k in ('valid_from', 'valid_until'))
        due = end - (end - start) / 4
        self.assertEqual(datetime.fromisoformat(metadata['renew_at']), due)
        self.assertFalse(lifetime_status(metadata, due - timedelta(microseconds=1))['due'])
        status = lifetime_status(metadata, due)
        self.assertTrue(status['due'])
        self.assertAlmostEqual(status['remaining_percent'], 25)
        self.assertTrue(lifetime_status(metadata, end)['expired'])
        self.assertTrue(lifetime_status(metadata, start - timedelta(seconds=1))['not_yet_valid'])
        self.assertIn('webapp', metadata['sans'])
        configure(self.admin, authority.pk, self.values(authority.policy, deployment_days=45), 1)
        generation.refresh_from_db()
        self.assertEqual(generation.metadata, metadata)
        self.assertEqual(generation.policy.revision, 1)
        authority.refresh_from_db()
        self.assertEqual(authority.policy.revision, 2)
        self.assertEqual(authority.policy.deployment_days, 45)
        self.assertEqual(AuditEvent.objects.get(action='ca.policy.updated').target, str(authority.pk))

    def test_policy_rejects_bad_durations_subject_sans_and_stale_edits(self):
        authority = CertificateAuthority.objects.get(scope='browser')
        for changes in ({'ca_days': 1}, {'deployment_days': 4000}, {'crl_days': 0},
                        {'rollout_seconds': 1}, {'overlap_seconds': 604800},
                        {'ca_days': 30}, {'subject': {'common_name': 'another-owner'}},
                        {'subject': {'country': 'bad'}}, {'subject': {'organization': ['invalid']}},
                        {'approved_sans': ['*.example.test']}, {'approved_sans': ['https://localhost']},
                        {'approved_sans': ['localhost']}, {'approved_sans': ['UPPER.example.test']}):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                configure(self.admin, authority.pk, self.values(authority.policy, **changes), 1)
        self.assertEqual(authority.policies.count(), 1)
        with self.assertRaises(ValidationError):
            configure(self.admin, authority.pk, self.values(authority.policy), 99)
        with self.assertRaises(PermissionDenied):
            configure(self.operator, authority.pk, self.values(authority.policy), 1)

    def test_instance_device_and_crl_inventory_and_new_issuance_policy(self):
        instance = self.create_instance()
        authority = CertificateAuthority.objects.get(instance=instance)
        before = bytes(instance.encrypted_pki)
        configure(self.admin, authority.pk, self.values(authority.policy, device_days=30, crl_days=3,
                  subject={'organization': 'Example', 'country': 'DE'}), 1)
        instance.refresh_from_db()
        self.assertTrue(bytes(instance.encrypted_pki) == before)
        user = VPNUser.objects.create(name='VPN user')
        group = VPNGroup.objects.create(name='VPN access')
        group.members.add(user)
        group.instances.add(instance)
        services.issue_profile(self.admin, instance.pk, user, 'Laptop')
        device = instance.devices.get()
        gen = authority.credentials.get(purpose='vpn-device').desired
        self.assertIsNone(gen.encrypted_private)
        self.assertEqual(gen.policy.revision, 2)
        self.assertAlmostEqual((device.expires_at - timezone.now()).total_seconds() / 86400, 30, places=2)
        self.assertIn('O=Example', gen.metadata['subject'])
        services.instance_action(self.admin, instance.pk, 'renew-crl')
        crl = authority.credentials.get(purpose='crl').desired
        self.assertAlmostEqual(crl.metadata['lifetime_seconds'] / 86400, 3, places=3)
        self.assertGreater(crl.metadata['crl_number'], 1)
        self.assertEqual(authority.credentials.get(purpose='crl').generations.count(), 2)
        services.revoke_device(self.admin, device.pk)
        gen.refresh_from_db()
        self.assertIsNotNone(gen.revoked_at)
        self.assertEqual(gen.state, 'revoked')
        crl = authority.credentials.get(purpose='crl').desired
        self.assertIn(device.serial, crl.metadata['revoked_serials'])

    def test_inventory_and_configure_ui_permissions_csrf_and_persistence(self):
        url = reverse('ca-management')
        authority = CertificateAuthority.objects.get(scope='browser')
        edit = reverse('ca-configure', args=[authority.pk])
        self.assertEqual(self.client.get(url, secure=True).status_code, 302)
        for user in (self.viewer, self.operator):
            self.client.force_login(user)
            self.assertEqual(self.client.get(url, secure=True).status_code, 403)
            self.assertEqual(self.client.post(edit, {}, secure=True).status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.get(url, secure=True)
        self.assertContains(response, 'CA Management')
        self.assertContains(response, 'Configure')
        self.assertNotContains(response, 'PRIVATE KEY')
        response = self.client.get(edit, secure=True)
        self.assertContains(response, 'CA validity (days)')
        payload = self.values(authority.policy, ca_days=4000, deployment_days=60)
        payload.update(expected_revision=1, subject='{}', approved_sans='\n'.join(authority.policy.approved_sans))
        self.assertEqual(self.client.post(edit, payload, secure=True).status_code, 302)
        authority.refresh_from_db()
        self.assertEqual(authority.policy.ca_days, 4000)
        self.assertEqual(authority.policy.deployment_days, 60)
        self.assertEqual(self.client.post(edit, payload, secure=True).status_code, 200)
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.admin)
        self.assertEqual(csrf.post(edit, payload, secure=True).status_code, 403)

    def test_jobs_and_acknowledgements_survive_reload_with_unique_retry_key(self):
        generation = CredentialGeneration.objects.filter(credential__purpose='controller').get()
        now = timezone.now()
        job = CredentialJob.objects.create(credential=generation.credential, target=generation,
            idempotency_key='controller:1:renew', action='renew', due_at=now,
            deadline=now + timedelta(hours=1), overlap_until=now + timedelta(hours=2),
            attempts=2, next_attempt=now + timedelta(minutes=1), error_code='unreachable')
        boot = uuid4()
        participant = CredentialParticipant.objects.create(job=job, consumer='daemon:' + str(uuid4()),
            confirmed=generation, boot_id=boot, acknowledged_at=now, state='confirmed')
        job.refresh_from_db()
        participant.refresh_from_db()
        self.assertEqual(job.attempts, 2)
        self.assertEqual(job.target_id, generation.pk)
        self.assertEqual(participant.boot_id, boot)
        self.assertEqual(participant.confirmed_id, generation.pk)
        with self.assertRaises(IntegrityError), transaction.atomic():
            CredentialJob.objects.create(credential=generation.credential, idempotency_key=job.idempotency_key,
                                         action='renew', due_at=now)

    def test_control_policy_applies_to_new_enrollment_and_keeps_owner_names_fixed(self):
        import os
        from unittest.mock import patch
        from .models import Daemon
        authority = CertificateAuthority.objects.get(scope='control')
        configure(self.admin, authority.pk, self.values(authority.policy, deployment_days=40,
                  subject={'organization': 'Control organization'}), 1)
        daemon = Daemon.objects.first()
        token = secret()
        with patch.dict(os.environ, {'IANITORES_INIT_TOKEN': token}):
            response = self.client.post('/api/enroll/', {'daemon_id': str(daemon.pk),
                'enrollment_id': str(uuid4()), 'boot_id': str(uuid4())}, content_type='application/json',
                secure=True, HTTP_AUTHORIZATION='Bearer ' + token)
        self.assertEqual(response.status_code, 200)
        generation = authority.credentials.get(purpose='daemon', owner_key=str(daemon.pk)).desired
        self.assertAlmostEqual(generation.metadata['lifetime_seconds'] / 86400, 40 + 5 / 1440, places=3)
        self.assertIn('O=Control organization', generation.metadata['subject'])
        self.assertIsNotNone(generation.issuer_id)
        self.assertEqual(generation.policy.revision, 2)

    def test_control_and_instance_configuration_forms_preserve_hidden_fields(self):
        instance = self.create_instance()
        for authority in CertificateAuthority.objects.exclude(scope='browser'):
            self.client.force_login(self.admin)
            url = reverse('ca-configure', args=[authority.pk])
            response = self.client.get(url, secure=True)
            self.assertEqual(response.status_code, 200)
            payload = self.values(authority.policy, ca_days=4000)
            payload.update(expected_revision=1, subject='{}', approved_sans='injected.test')
            self.assertEqual(self.client.post(url, payload, secure=True).status_code, 302)
            authority.refresh_from_db()
            self.assertEqual(authority.policy.approved_sans, [])
            self.assertEqual(authority.policy.ca_days, 4000)


class CredentialSchemaMigrationTests(TransactionTestCase):
    def test_existing_encrypted_records_are_unchanged_by_schema_upgrade(self):
        executor = MigrationExecutor(connection)
        latest = executor.loader.graph.leaf_nodes()
        old = [('control', '0007_multiple_daemons')]
        executor.migrate(old)
        try:
            apps = executor.loader.project_state(old).apps
            installation = apps.get_model('control', 'Installation').objects.create(
                salt=b's' * 32, wrapped_key=b'existing-wrapped-key', encrypted_credentials=b'existing-encrypted-pki')
            original_id = installation.identity
            MigrationExecutor(connection).migrate(latest)
            current = Installation.objects.get(pk=installation.pk)
            self.assertEqual(current.identity, original_id)
            self.assertTrue(bytes(current.encrypted_credentials) == b'existing-encrypted-pki')
            self.assertFalse(CertificateAuthority.objects.exists())
            # Decrypted inventory backfill occurs only after authenticated vault unlock.
        finally:
            MigrationExecutor(connection).migrate(latest)
