"""Controlled-clock coverage for all internal credential classes and retry state."""
from datetime import datetime, timedelta
import os
from unittest.mock import patch
from uuid import uuid4

from django.core.exceptions import ValidationError
from django.db import transaction
from django.test import TestCase
from django.utils import timezone

from . import test_ca_management as fixtures
from . import deployment_pki
from .credential_inventory import record, configure
from .credential_policy import POLICY_FIELDS
from .credential_lifecycle import control_job
from .credential_scheduler import check_credential, run_due, delivery_failed, MAX_CHECKS
from .models import (CredentialRenewal, CredentialGeneration, CredentialJob, CertificateAuthority,
                     ManagedCredential, Daemon)
from .test_credentials import secret


class CredentialSchedulerTests(TestCase):
    setUpTestData = fixtures.CAManagementTests.__dict__['setUpTestData']
    setUp = fixtures.CAManagementTests.setUp
    create_instance = fixtures.CAManagementTests.create_instance
    device = fixtures.CAManagementTests.device
    credential = fixtures.CAManagementTests.credential
    action = fixtures.CAManagementTests.action

    def full_inventory(self):
        self.device()
        daemon = Daemon.objects.first()
        with patch.dict(os.environ, {'IANITORES_INIT_TOKEN': secret()}) as env:
            self.assertEqual(self.client.post('/api/enroll/', {'daemon_id': str(daemon.pk),
                'enrollment_id': str(uuid4()), 'boot_id': str(uuid4())}, content_type='application/json',
                secure=True, HTTP_AUTHORIZATION='Bearer ' + env['IANITORES_INIT_TOKEN']).status_code, 200)
        return list(ManagedCredential.objects.values_list('pk', flat=True))

    def clock(self, value):
        return patch('django.utils.timezone.now', return_value=value)

    def due(self, credential):
        return datetime.fromisoformat(credential.desired.metadata['renew_at'])

    def test_before_at_after_threshold_for_each_ca_leaf_and_crl_class(self):
        ids = self.full_inventory()
        self.assertEqual(len(ids), 9)
        for credential_id in ids:
            with self.subTest(credential_id=credential_id), transaction.atomic():
                credential = ManagedCredential.objects.get(pk=credential_id)
                due = self.due(credential)
                before = CredentialGeneration.objects.count()
                with self.clock(due - timedelta(microseconds=1)):
                    renewal = check_credential(credential.pk)
                self.assertEqual(renewal.state, 'scheduled')
                self.assertEqual(CredentialGeneration.objects.count(), before)
                with self.clock(due):
                    renewal = check_credential(credential.pk)
                self.assertEqual(renewal.state, 'awaiting-delivery', renewal.error_code)
                self.assertIsNotNone(renewal.job_id)
                self.assertEqual(renewal.job.target.policy_id, credential.authority.policy_id)
                count, job = CredentialGeneration.objects.count(), renewal.job_id
                with self.clock(due + timedelta(seconds=1)):
                    repeated = check_credential(credential.pk)
                self.assertEqual(repeated.job_id, job)
                self.assertEqual(CredentialGeneration.objects.count(), count)
                transaction.set_rollback(True)

    def test_custom_signed_lifetime_controls_due_date_and_policy_edits_do_not_move_it(self):
        authority = CertificateAuthority.objects.get(scope='browser')
        pair = deployment_pki.issue(self.credentials['browser_ca'], ['localhost', 'webapp'], days=17)
        generation = record(authority, 'browser', 'browser', pair['cert'], pair['key'],
                            authority.credentials.get(purpose='ca').desired)
        values = {f: getattr(authority.policy, f) for f in POLICY_FIELDS}
        configure(self.admin, authority.pk, {**values, 'deployment_days': 45}, 1)
        credential = generation.credential
        credential.refresh_from_db()
        due = self.due(credential)
        with self.clock(due):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.due_at, due)
        self.assertEqual(renewal.job.target.policy.deployment_days, 45)
        self.assertAlmostEqual(renewal.job.target.metadata['lifetime_seconds'] / 86400, 45 + 5 / 1440, places=3)

    def test_issuer_is_renewed_before_leaf_if_only_shortened_replacement_would_fit(self):
        credential = self.credential()
        # A long future leaf policy exceeds the old issuer's remaining lifetime.
        authority = credential.authority
        values = {f: getattr(authority.policy, f) for f in POLICY_FIELDS}
        configure(self.admin, authority.pk, {**values, 'deployment_days': 3600}, 1)
        with self.clock(self.due(credential)):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.state, 'awaiting-delivery')
        self.assertIsNotNone(renewal.job.parent_id)
        root = renewal.job.parent
        self.assertEqual(root.credential.purpose, 'ca')
        self.assertEqual(renewal.job.target.issuer_id, root.target_id)
        self.assertLessEqual(datetime.fromisoformat(renewal.job.target.metadata['valid_until']),
                             datetime.fromisoformat(root.target.metadata['valid_until']))
        count = CredentialGeneration.objects.count()
        with self.clock(self.due(credential) + timedelta(minutes=5)):
            check_credential(credential.pk)
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_manual_refresh_uses_same_issuer_lifetime_guard(self):
        credential = self.credential()
        authority = credential.authority
        values = {f: getattr(authority.policy, f) for f in POLICY_FIELDS}
        configure(self.admin, authority.pk, {**values, 'deployment_days': 3600}, 1)
        credential = ManagedCredential.objects.get(pk=credential.pk)
        with self.clock(self.due(credential)), self.assertRaises(ValidationError):
            self.action(credential)

    def test_failed_staging_persists_bounded_retry_and_never_partially_issues(self):
        credential = self.credential()
        due = self.due(credential)
        count = CredentialGeneration.objects.count()
        CredentialRenewal.objects.exclude(credential=credential).update(next_check=due + timedelta(days=1))
        with self.clock(due), patch('control.credential_signing.certificate', side_effect=ValueError('secret-not-for-storage')):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.state, 'blocked')
        self.assertEqual(renewal.attempts, 1)
        self.assertEqual(renewal.error_code, 'renewal_failed')
        self.assertEqual(renewal.next_check, due + timedelta(seconds=60))
        self.assertEqual(CredentialGeneration.objects.count(), count)
        self.assertFalse(CredentialJob.objects.exists())
        with self.clock(due + timedelta(seconds=59)):
            self.assertEqual(run_due(), 0)
        with self.clock(due + timedelta(seconds=60)):
            self.assertEqual(run_due(), 1)
        renewal.refresh_from_db()
        self.assertEqual(renewal.state, 'awaiting-delivery')

    def test_delivery_backoff_reuses_signed_target_across_restart_and_clock_changes(self):
        credential = self.credential()
        due = self.due(credential)
        with self.clock(due):
            renewal = check_credential(credential.pk)
            job = delivery_failed(renewal.job_id, 'unreachable')
        self.assertGreater(job.next_attempt, due)
        count = CredentialGeneration.objects.count()
        with self.clock(due + timedelta(seconds=1)):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.state, 'failed')
        self.assertGreaterEqual(renewal.next_check, job.next_attempt)
        with self.clock(due - timedelta(hours=1)):
            backwards = check_credential(credential.pk)
        self.assertEqual(backwards.job_id, job.pk)
        self.assertGreaterEqual(backwards.next_check, job.next_attempt)
        for _ in range(10):
            with self.clock(job.next_attempt):
                job = delivery_failed(job.pk, 'unreachable')
            self.assertLessEqual((job.next_attempt - job.last_attempt_at).total_seconds(), 3600)
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_cancelled_automatic_event_does_not_silently_reappear(self):
        credential = self.credential()
        due = self.due(credential)
        with self.clock(due):
            renewal = check_credential(credential.pk)
        control_job(self.admin, renewal.job_id, 'cancel')
        count = CredentialGeneration.objects.count()
        with self.clock(due + timedelta(minutes=1)):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.state, 'cancelled')
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_manual_pending_rollout_is_reused_and_cannot_be_cancelled_by_scheduler(self):
        credential = self.credential()
        job = self.action(credential)
        count = CredentialGeneration.objects.count()
        with self.clock(self.due(credential)):
            renewal = check_credential(credential.pk)
        self.assertEqual(renewal.job_id, job.pk)
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_external_material_due_without_replacement_never_calls_signer(self):
        credential = self.credential()
        credential.desired.source = 'path'
        credential.desired.save(update_fields=['source'])
        with self.clock(self.due(credential)), patch('control.credential_signing.certificate') as signer:
            renewal = check_credential(credential.pk)
        signer.assert_not_called()
        self.assertEqual(renewal.state, 'external-due')
        self.assertEqual(renewal.error_code, 'external_replacement_required')

    def test_external_replacement_already_staged_is_monitored_as_pending_delivery(self):
        credential = self.credential()
        job = self.action(credential)
        for generation in (credential.desired, job.target):
            generation.source = 'upload'
            generation.save(update_fields=['source'])
        with self.clock(self.due(credential)), patch('control.credential_signing.certificate') as signer:
            renewal = check_credential(credential.pk)
        signer.assert_not_called()
        self.assertEqual(renewal.job_id, job.pk)
        self.assertEqual(renewal.state, 'awaiting-delivery')

    def test_overdue_startup_check_is_bounded_and_fair(self):
        self.device()
        now = timezone.now() + timedelta(days=100)
        with self.clock(now):
            self.assertEqual(run_due(limit=2), 2)
            self.assertEqual(CredentialRenewal.objects.filter(last_checked=now).count(), 2)
        with self.clock(now + timedelta(seconds=2)):
            self.assertEqual(run_due(limit=2), 2)
        self.assertEqual(CredentialRenewal.objects.filter(last_checked__isnull=False).count(), 4)
        with self.assertRaises(ValueError):
            run_due(limit=MAX_CHECKS + 1)

    def test_revoked_authority_is_never_reopened_for_automatic_renewal(self):
        ca = self.credential('ca')
        self.action(ca, 'retire')
        count = CredentialGeneration.objects.count()
        with self.clock(self.due(ca)):
            renewal = check_credential(ca.pk)
        self.assertEqual(renewal.state, 'blocked')
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_partial_ca_family_failure_rolls_back_all_staging(self):
        ca = self.credential('ca')
        from .credential_signing import certificate
        calls = []
        def partial(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                raise ValueError('private exception text')
            return certificate(*args, **kwargs)
        count = CredentialGeneration.objects.count()
        with self.clock(self.due(ca)), patch('control.credential_signing.certificate', side_effect=partial):
            renewal = check_credential(ca.pk)
        self.assertEqual(renewal.state, 'blocked')
        self.assertEqual(CredentialGeneration.objects.count(), count)
        self.assertFalse(CredentialJob.objects.exists())

    def test_new_configured_generation_resets_cursor_without_moving_old_signed_due(self):
        credential = self.credential()
        old_due = self.due(credential)
        job = self.action(credential)
        control_job(self.admin, job.pk, 'cancel')
        renewal = CredentialRenewal.objects.get(credential=credential)
        renewal.attempts = 5
        renewal.save()
        pair = deployment_pki.issue(self.credentials['browser_ca'], ['localhost', 'webapp'], days=40)
        new = record(credential.authority, 'browser', 'browser', pair['cert'], pair['key'], credential.desired.issuer)
        renewal.refresh_from_db()
        self.assertEqual(renewal.base_id, new.pk)
        self.assertEqual(renewal.attempts, 0)
        self.assertIsNone(renewal.job_id)
        self.assertNotEqual(renewal.due_at, old_due)

    def test_policy_requires_issuer_to_cover_leaf_and_rollout_margin(self):
        ca = self.credential('ca')
        values = {f: getattr(ca.authority.policy, f) for f in POLICY_FIELDS}
        with self.assertRaises(ValidationError):
            configure(self.admin, ca.authority_id, {**values, 'ca_days': 90, 'deployment_days': 90}, 1)
