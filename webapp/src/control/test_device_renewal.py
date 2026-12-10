"""Real EC proofs, CSR issuance, replay fences and client installation reports."""
import base64
from datetime import datetime
import json
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from django.test import Client, TestCase
from django.utils import timezone

from . import test_ca_management as fixtures
from . import services
from .credential_scheduler import check_credential
from .device_renewal import canonical_proof
from .models import (CredentialJob, CredentialGeneration, DeviceRenewalChallenge, VPNUser, VPNGroup,
                     ManagedCredential, LoginThrottle)


class DeviceRenewalTests(TestCase):
    setUpTestData = fixtures.CAManagementTests.__dict__['setUpTestData']
    create_instance = fixtures.CAManagementTests.create_instance
    action = fixtures.CAManagementTests.action

    def setUp(self):
        fixtures.CAManagementTests.setUp(self)
        self.client = Client(enforce_csrf_checks=True)
        self.instance = self.create_instance()
        self.user = VPNUser.objects.create(name='Renewing VPN user')
        group = VPNGroup.objects.create(name='Renewal access')
        group.instances.add(self.instance)
        group.members.add(self.user)
        self.device, self.key = self.profile('Laptop')
        self.credential = ManagedCredential.objects.get(purpose='vpn-device', owner_key=str(self.device.pk))

    def profile(self, label):
        device, profile = services.issue_profile(self.admin, self.instance.pk, self.user, label)
        key = serialization.load_pem_private_key(profile.split('<key>\n', 1)[1].split('</key>', 1)[0].encode(), password=None)
        return device, key

    def url(self, intent, device=None):
        return f'/api/devices/{(device or self.device).pk}/renewal/{intent}/'

    def challenge(self, intent):
        response = self.client.post(self.url('challenge'), {'intent': intent}, content_type='application/json', secure=True)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def body(self, intent, *, challenge=None, key=None, installation_key=None, **extra):
        challenge = challenge or self.challenge(intent)
        body = {k: challenge[k] for k in ('challenge_id', 'nonce')}
        body.update(extra)
        payload = canonical_proof(self.device.pk, intent, body)
        body['signature'] = base64.b64encode((key or self.key).sign(payload, ec.ECDSA(hashes.SHA256()))).decode()
        if installation_key:
            body['installation_signature'] = base64.b64encode(installation_key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()
        return body

    def post(self, intent, body):
        return self.client.post(self.url(intent), body, content_type='application/json', secure=True)

    def csr(self, key):
        # Client-chosen identity and privileges must never become issued identity.
        return (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, 'another-device')]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('attacker.invalid')]), False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())

    def test_automatic_certificate_handoff_and_installation_report_need_proofs(self):
        due = datetime.fromisoformat(self.credential.desired.metadata['renew_at'])
        with patch('django.utils.timezone.now', return_value=due):
            renewal = check_credential(self.credential.pk)
            self.assertEqual(renewal.state, 'awaiting-delivery')
            response = self.post('fetch', self.body('fetch'))
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertEqual(data['generation'], renewal.job.target_id)
            self.assertEqual(data['runtime_activation'], 'unconfirmed')
            self.assertNotIn('PRIVATE KEY', response.content.decode())
            self.assertEqual(response['Cache-Control'], 'no-store')
            response = self.post('ack', self.body('ack', generation=data['generation'], installation_key=self.key))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['status'], 'installation-reported')
        participant = renewal.job.participants.get()
        self.assertIsNotNone(participant.acknowledged_at)
        self.assertEqual(participant.confirmed_id, data['generation'])
        self.credential.refresh_from_db()
        self.assertIsNone(self.credential.active_id)
        self.assertNotEqual(self.credential.desired_id, data['generation'])

    def test_csr_requires_old_key_authorization_and_keeps_private_key_on_device(self):
        new_key = ec.generate_private_key(ec.SECP256R1())
        body = self.body('csr', csr=self.csr(new_key))
        response = self.post('csr', body)
        self.assertEqual(response.status_code, 200)
        generation = CredentialGeneration.objects.get(pk=response.json()['generation'])
        self.assertIsNone(generation.encrypted_private)
        cert = x509.load_pem_x509_certificate(generation.public_pem.encode())
        self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, 'device-' + str(self.device.pk))
        self.assertEqual(cert.public_key().public_numbers(), new_key.public_key().public_numbers())
        with self.assertRaises(x509.ExtensionNotFound):
            cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        self.assertEqual(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value), [ExtendedKeyUsageOID.CLIENT_AUTH])
        response = self.post('ack', self.body('ack', generation=generation.pk, installation_key=new_key))
        self.assertEqual(response.status_code, 200)

    def test_repeated_csr_key_reuses_same_signed_target(self):
        key = ec.generate_private_key(ec.SECP256R1())
        pem = self.csr(key)
        first = self.post('csr', self.body('csr', csr=pem))
        count = CredentialGeneration.objects.count()
        repeated = self.post('csr', self.body('csr', csr=pem))
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(repeated.json()['generation'], first.json()['generation'])
        self.assertEqual(CredentialGeneration.objects.count(), count)

    def test_signature_nonce_and_operation_are_bound_and_replay_is_rejected(self):
        self.action(self.credential)
        challenge = self.challenge('fetch')
        body = self.body('fetch', challenge=challenge)
        self.assertEqual(self.post('fetch', body).status_code, 200)
        self.assertEqual(self.post('fetch', body).status_code, 403)
        self.assertIsNotNone(DeviceRenewalChallenge.objects.get(pk=challenge['challenge_id']).used_at)
        challenge = self.challenge('fetch')
        body = self.body('fetch', challenge=challenge)
        self.assertEqual(self.post('csr', {**body, 'csr': self.csr(self.key)}).status_code, 403)
        body['nonce'] = base64.b64encode(b'wrong nonce').decode()
        self.assertEqual(self.post('fetch', body).status_code, 403)

    def test_another_device_key_admin_session_and_init_token_do_not_authorize(self):
        self.action(self.credential)
        other, other_key = self.profile('Other laptop')
        body = self.body('fetch', key=other_key)
        self.assertEqual(self.post('fetch', body).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.post('fetch', body).status_code, 403)
        response = self.client.post(self.url('fetch'), body, content_type='application/json',
            secure=True, HTTP_AUTHORIZATION='Bearer generic-init-token')
        self.assertEqual(response.status_code, 403)
        body = self.body('fetch')
        response = self.client.post(self.url('fetch', other), body, content_type='application/json', secure=True)
        self.assertEqual(response.status_code, 403)

    def test_expired_challenge_disabled_user_and_revoked_certificate_fail_closed(self):
        challenge = self.challenge('fetch')
        body = self.body('fetch', challenge=challenge)
        DeviceRenewalChallenge.objects.filter(pk=challenge['challenge_id']).update(expires_at=timezone.now())
        self.assertEqual(self.post('fetch', body).status_code, 403)
        self.user.enabled = False
        self.user.save()
        self.assertEqual(self.client.post(self.url('challenge'), {'intent': 'fetch'}, content_type='application/json', secure=True).status_code, 403)
        self.user.enabled = True
        self.user.save()
        services.revoke_device(self.admin, self.device.pk)
        self.assertEqual(self.client.post(self.url('challenge'), {'intent': 'fetch'}, content_type='application/json', secure=True).status_code, 403)

    def test_invalid_csr_rolls_back_issuance_and_consumes_authorized_nonce(self):
        key = ec.generate_private_key(ec.SECP256R1())
        csr = x509.load_pem_x509_csr(self.csr(key).encode())
        der = bytearray(csr.public_bytes(serialization.Encoding.DER))
        der[-1] ^= 1
        encoded = base64.b64encode(der).decode()
        bad = '-----BEGIN CERTIFICATE REQUEST-----\n' + encoded + '\n-----END CERTIFICATE REQUEST-----\n'
        body = self.body('csr', csr=bad)
        count = CredentialGeneration.objects.count()
        self.assertEqual(self.post('csr', body).status_code, 409)
        self.assertEqual(CredentialGeneration.objects.count(), count)
        self.assertEqual(self.post('csr', body).status_code, 403)

    def test_ack_requires_target_key_proof_and_cannot_ack_another_generation(self):
        job = self.action(self.credential)
        wrong_key = ec.generate_private_key(ec.SECP256R1())
        response = self.post('ack', self.body('ack', generation=job.target_id, installation_key=wrong_key))
        self.assertEqual(response.status_code, 409)
        self.assertIsNone(job.participants.get().acknowledged_at)
        response = self.post('ack', self.body('ack', generation=self.credential.desired_id, installation_key=self.key))
        self.assertEqual(response.status_code, 409)

    def test_pending_ca_rollout_blocks_unscheduled_device_key_change(self):
        ca = self.credential.authority.credentials.get(purpose='ca')
        self.action(ca)
        key = ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(self.post('csr', self.body('csr', csr=self.csr(key))).status_code, 409)

    def test_request_bounds_https_post_and_rate_limits(self):
        self.assertEqual(self.client.get(self.url('challenge'), secure=True).status_code, 405)
        self.assertNotEqual(self.client.post(self.url('challenge'), {'intent': 'fetch'}, content_type='application/json').status_code, 200)
        self.assertEqual(self.client.post(self.url('fetch'), 'x' * 17000, content_type='application/json', secure=True).status_code, 400)
        LoginThrottle.objects.create(fingerprint='device-renewal', attempts=512, window_start=timezone.now())
        response = self.client.post(self.url('challenge'), {'intent': 'fetch'}, content_type='application/json', secure=True)
        self.assertEqual(response.status_code, 429)
