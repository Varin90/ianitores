"""Manual CA operations, immutable staging and security decisions, on both DBs."""
from datetime import timedelta
import os
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.core.exceptions import PermissionDenied, ValidationError
from django.test import TestCase, Client
from django.urls import reverse
from django.utils import timezone

from . import test_credential_inventory as fixtures
from . import services, controller
from .credential_inventory import synchronize
from .credential_lifecycle import request_action, control_job
from .credential_status import credential_summary
from .models import (CertificateAuthority, CredentialJob, CredentialParticipant, CredentialGeneration,
                     Daemon, VPNUser, VPNGroup, Installation, AuditEvent)
from .test_credentials import secret


def public_key(generation):
    return x509.load_pem_x509_certificate(generation.public_pem.encode()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class CAManagementTests(TestCase):
    setUpTestData = classmethod(fixtures.CredentialInventoryTests.setUpTestData.__func__)
    setUp = fixtures.CredentialInventoryTests.setUp
    create_instance = fixtures.CredentialInventoryTests.create_instance

    def credential(self, purpose='browser', scope='browser'):
        return CertificateAuthority.objects.get(scope=scope).credentials.get(purpose=purpose)

    def action(self, credential, action='renew', **overrides):
        return request_action(self.admin, credential.pk, action, **{
            'request_id': uuid4(), 'expected_generation': credential.desired_id,
            'expected_policy': credential.authority.policy.revision, **overrides})

    def device(self):
        instance = self.create_instance()
        user = VPNUser.objects.create(name='Device user')
        group = VPNGroup.objects.create(name='Device access')
        group.instances.add(instance)
        group.members.add(user)
        services.issue_profile(self.admin, instance.pk, user, 'Laptop')
        return instance, user, instance.devices.get()

    def test_refresh_and_key_rotation_are_distinct_and_never_implicitly_activated(self):
        credential = self.credential()
        original = credential.desired
        job = self.action(credential)
        credential.refresh_from_db()
        self.assertEqual(credential.desired_id, original.pk)
        self.assertIsNone(credential.active_id)
        self.assertEqual(public_key(job.target), public_key(original))
        self.assertNotEqual(job.target.metadata['serial'], original.metadata['serial'])
        self.assertEqual(job.target.state, 'staged')
        control_job(self.admin, job.pk, 'cancel')
        rotated = self.action(credential, 'rotate-key')
        self.assertNotEqual(public_key(rotated.target), public_key(original))
        self.assertEqual(x509.load_pem_x509_certificate(rotated.target.public_pem.encode()).subject,
                         x509.load_pem_x509_certificate(original.public_pem.encode()).subject)

    def test_ca_replacement_stages_eligible_descendants_with_valid_signatures(self):
        instance, user, device = self.device()
        ca = self.credential('ca', 'instance')
        job = self.action(ca, 'rotate-key')
        children = list(job.children.select_related('target'))
        self.assertEqual(len(children), 3)  # VPN server, device and CRL
        new_ca = x509.load_pem_x509_certificate(job.target.public_pem.encode())
        new_ca.verify_directly_issued_by(new_ca)
        self.assertNotEqual(public_key(job.target), public_key(ca.desired))
        for child in children:
            self.assertEqual(child.target.issuer_id, job.target_id)
            if child.credential.purpose == 'crl':
                self.assertTrue(x509.load_pem_x509_crl(child.target.public_pem.encode()).is_signature_valid(new_ca.public_key()))
            else:
                x509.load_pem_x509_certificate(child.target.public_pem.encode()).verify_directly_issued_by(new_ca)
            if child.credential.purpose == 'vpn-device':
                self.assertIsNone(child.target.encrypted_private)
        self.assertGreater(job.participants.count(), 1)

    def test_idempotent_request_retry_and_restart_do_not_reissue_or_reset_staging(self):
        credential = self.credential()
        request_id = uuid4()
        job = self.action(credential, request_id=request_id)
        before = CredentialGeneration.objects.count()
        repeated = self.action(credential, request_id=request_id)
        self.assertEqual(repeated.pk, job.pk)
        control_job(self.admin, job.pk, 'retry')
        synchronize()
        job.refresh_from_db()
        self.assertEqual(CredentialGeneration.objects.count(), before)
        self.assertIsNotNone(job.next_attempt)
        self.assertEqual(job.target.state, 'staged')
        with self.assertRaises(ValidationError):
            self.action(credential, 'rotate-key', request_id=request_id)
        with self.assertRaises(ValidationError):
            self.action(credential)

    def test_cancel_checks_entire_tree_and_never_cancels_acknowledged_activation(self):
        ca = self.credential('ca')
        job = self.action(ca)
        child = job.children.get()
        participant = child.participants.first()
        participant.acknowledged_at = timezone.now()
        participant.save()
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'cancel')
        job.refresh_from_db()
        self.assertEqual(job.state, 'staged')

    def test_compromise_blocks_issuance_and_stages_new_key_without_overlap(self):
        instance, user, device = self.device()
        ca = self.credential('ca', 'instance')
        old_key = public_key(ca.desired)
        job = self.action(ca, 'compromise')
        self.assertTrue(job.emergency)
        self.assertLessEqual(job.overlap_until, job.due_at)
        self.assertNotEqual(old_key, public_key(job.target))
        ca.authority.refresh_from_db()
        self.assertEqual(ca.authority.blocked_reason, 'compromise')
        for child in job.children.all():
            self.assertTrue(child.emergency)
            self.assertLessEqual(child.overlap_until, child.due_at)
        with self.assertRaises(ValidationError):
            services.issue_profile(self.admin, instance.pk, user, 'New device')
        with self.assertRaises(ValidationError):
            services.instance_action(self.admin, instance.pk, 'start')
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'cancel')
        synchronize()
        ca.desired.refresh_from_db()
        self.assertIsNotNone(ca.desired.revoked_at)

    def test_retirement_keeps_keys_history_and_requires_explicit_recovery(self):
        ca = self.credential('ca')
        before = CredentialGeneration.objects.count()
        job = self.action(ca, 'retire')
        self.assertEqual(CredentialGeneration.objects.count(), before)
        self.assertEqual(job.target_id, ca.desired_id)
        self.assertIsNotNone(job.target.encrypted_private)
        with self.assertRaises(ValidationError):
            self.action(ca, 'renew')
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'cancel')

    def test_device_revocation_commits_reason_crl_and_cannot_be_cancelled(self):
        instance, user, device = self.device()
        credential = self.credential('vpn-device', 'instance')
        request_id = uuid4()
        job = self.action(credential, 'revoke', reason='key_compromise', request_id=request_id)
        self.assertEqual(self.action(credential, 'revoke', reason='key_compromise', request_id=request_id).pk, job.pk)
        device.refresh_from_db()
        self.assertEqual(device.revocation_reason, 'key_compromise')
        self.assertIsNotNone(device.revoked_at)
        crl = self.credential('crl', 'instance').desired
        revoked = x509.load_pem_x509_crl(crl.public_pem.encode()).get_revoked_certificate_by_serial_number(int(device.serial, 16))
        self.assertEqual(revoked.extensions.get_extension_for_class(x509.CRLReason).value.reason, x509.ReasonFlags.key_compromise)
        with self.assertRaises(ValidationError):
            control_job(self.admin, job.pk, 'cancel')
        with self.assertRaises(ValidationError):
            self.action(credential, 'renew')

    def test_crl_refresh_retains_revoked_serials_and_advances_cancelled_numbers(self):
        instance, user, device = self.device()
        services.revoke_device(self.admin, device.pk)
        ca = self.credential('ca', 'instance')
        first = self.action(ca, 'refresh-crl')
        generation = first.children.get().target
        self.assertIn(device.serial, generation.metadata['revoked_serials'])
        control_job(self.admin, first.pk, 'cancel')
        second = self.action(ca, 'refresh-crl')
        self.assertGreater(second.children.get().target.metadata['crl_number'], generation.metadata['crl_number'])

    def test_control_crl_can_be_staged_without_claiming_an_active_crl(self):
        ca = self.credential('ca', 'control')
        job = self.action(ca, 'refresh-crl')
        child = job.children.get()
        self.assertIsNone(child.credential.desired_id)
        self.assertEqual(child.target.metadata['crl_number'], 1)

    def test_stale_unauthorized_external_and_unmanaged_key_actions_are_rejected(self):
        credential = self.credential()
        for actor in (self.viewer, self.operator):
            with self.assertRaises(PermissionDenied):
                request_action(actor, credential.pk, 'renew', request_id=uuid4(),
                    expected_generation=credential.desired_id, expected_policy=1)
        with self.assertRaises(ValidationError):
            self.action(credential, expected_generation=0)
        with self.assertRaises(ValidationError):
            self.action(credential, expected_policy=99)
        credential.desired.source = 'upload'
        credential.desired.save(update_fields=['source'])
        with self.assertRaises(ValidationError):
            self.action(credential)
        instance, user, device = self.device()
        with self.assertRaises(ValidationError):
            self.action(self.credential('vpn-device', 'instance'), 'rotate-key')

    def test_status_is_public_and_distinguishes_unconfirmed_failed_and_unreachable(self):
        credential = self.credential()
        self.assertEqual(credential_summary(credential)['awaiting'], 'unknown')
        job = self.action(credential)
        job.error_code = 'private-material-must-not-be-displayed'
        job.state = 'failed'
        job.save()
        self.client.force_login(self.admin)
        url = reverse('ca-detail', args=[credential.authority_id])
        response = self.client.get(url, secure=True)
        self.assertContains(response, 'failed')
        self.assertContains(response, 'Unknown')
        self.assertNotContains(response, job.error_code)
        self.assertNotContains(response, 'PRIVATE KEY')
        participant = job.participants.first()
        participant.state = 'unreachable'
        participant.save()
        self.assertEqual(credential_summary(credential)['status'], 'unreachable')

    def test_public_downloads_contain_only_verified_public_material_and_require_admin(self):
        credential = self.credential()
        url = reverse('ca-public-download', args=[credential.desired_id, 'chain'])
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(url, secure=True).status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.get(url, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.count(b'BEGIN CERTIFICATE'), 2)
        self.assertNotIn(b'PRIVATE KEY', response.content)
        self.assertEqual(response['Cache-Control'], 'no-store')
        self.assertTrue(AuditEvent.objects.filter(action='ca.public.download').exists())
        self.assertEqual(self.client.get(reverse('ca-public-download', args=[credential.desired_id, 'private-key']), secure=True).status_code, 404)

    def test_action_confirmation_is_read_only_until_csrf_protected_post(self):
        credential = self.credential()
        url = reverse('ca-action', args=[credential.pk, 'renew'])
        self.client.force_login(self.admin)
        response = self.client.get(url, secure=True)
        self.assertContains(response, 'Affected consumers')
        self.assertFalse(CredentialJob.objects.exists())
        payload = {'request_id': uuid4(), 'expected_generation': credential.desired_id, 'expected_policy': 1, 'confirm': 'on'}
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.admin)
        self.assertEqual(csrf.post(url, payload, secure=True).status_code, 403)
        self.assertEqual(self.client.post(url, payload, secure=True).status_code, 302)
        self.assertEqual(CredentialJob.objects.count(), 1)
        job_url = reverse('ca-job-action', args=[CredentialJob.objects.get().pk, 'cancel'])
        self.assertEqual(self.client.get(job_url, secure=True).status_code, 405)
        self.assertEqual(csrf.post(job_url, secure=True).status_code, 403)

    def test_revoked_controller_is_not_used_for_normal_delivery(self):
        credential = self.credential('controller', 'control')
        self.action(credential, 'revoke')
        with self.assertRaisesRegex(ValueError, 'revoked'):
            controller.Transport(Daemon.objects.first())

    def test_daemon_revocation_uses_terminal_owner_revoke_and_bootstrap_stays_closed(self):
        daemon = Daemon.objects.first()
        token = secret()
        body = {'daemon_id': str(daemon.pk), 'enrollment_id': str(uuid4()), 'boot_id': str(uuid4())}
        with patch.dict(os.environ, {'IANITORES_INIT_TOKEN': token}):
            self.assertEqual(self.client.post('/api/enroll/', body, content_type='application/json',
                secure=True, HTTP_AUTHORIZATION='Bearer ' + token).status_code, 200)
            credential = self.credential('daemon', 'control')
            self.action(credential, 'revoke', reason='key_compromise')
            daemon.refresh_from_db()
            self.assertTrue(daemon.revoked)
            self.assertFalse(daemon.shutdown_confirmed)
            self.assertEqual(self.client.post('/api/enroll/', body, content_type='application/json',
                secure=True, HTTP_AUTHORIZATION='Bearer ' + token).status_code, 403)

    def test_server_revocation_stops_desired_intent_and_prevents_start_or_new_profiles(self):
        instance, user, device = self.device()
        credential = self.credential('vpn-server', 'instance')
        services.instance_action(self.admin, instance.pk, 'start')
        self.action(credential, 'revoke')
        instance.refresh_from_db()
        self.assertEqual(instance.desired_state, 'stopped')
        with self.assertRaises(ValidationError):
            services.instance_action(self.admin, instance.pk, 'start')
        with self.assertRaises(ValidationError):
            services.issue_profile(self.admin, instance.pk, user, 'Forbidden device')

    def test_security_action_supersedes_staging_without_erasing_signed_history(self):
        ca = self.credential('ca')
        first = self.action(ca)
        count = CredentialGeneration.objects.count()
        emergency = self.action(ca, 'compromise')
        first.refresh_from_db()
        self.assertEqual(first.state, 'cancelled')
        self.assertEqual(first.children.get().state, 'cancelled')
        self.assertGreater(CredentialGeneration.objects.count(), count)
        self.assertTrue(CredentialGeneration.objects.filter(pk=first.target_id).exists())
        self.assertTrue(emergency.emergency)
        with self.assertRaises(ValidationError):
            control_job(self.admin, first.pk, 'retry')

    def test_failed_staging_is_atomic_and_exception_details_are_redacted(self):
        credential = self.credential()
        before = CredentialGeneration.objects.count()
        url = reverse('ca-action', args=[credential.pk, 'renew'])
        self.client.force_login(self.admin)
        with patch('control.credential_signing.certificate', side_effect=ValueError('secret-not-for-ui')):
            response = self.client.post(url, {'request_id': uuid4(), 'expected_generation': credential.desired_id,
                'expected_policy': 1, 'confirm': 'on'}, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'secret-not-for-ui')
        self.assertContains(response, 'could not be staged')
        self.assertEqual(CredentialGeneration.objects.count(), before)
        self.assertFalse(CredentialJob.objects.exists())

    def test_status_uses_current_signed_expiry_and_external_source(self):
        from datetime import datetime
        credential = self.credential()
        end = datetime.fromisoformat(credential.desired.metadata['valid_until'])
        due = datetime.fromisoformat(credential.desired.metadata['renew_at'])
        with patch('control.credential_inventory.timezone.now', return_value=due):
            self.assertEqual(credential_summary(credential)['status'], 'due')
        with patch('control.credential_inventory.timezone.now', return_value=end):
            self.assertEqual(credential_summary(credential)['status'], 'expired')
        credential.desired.source = 'path'
        credential.desired.save(update_fields=['source'])
        self.assertTrue(credential_summary(credential)['external'])
