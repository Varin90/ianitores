"""Per-host assignment, enrollment fences and explicit operator recovery."""
import base64
import os
from unittest.mock import patch
from uuid import uuid4
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.test import TestCase, Client
from . import controller, daemon_services, enrollment, services
from .credential_store import initialize
from .crypto import decrypt
from .deployment_pki import initial_credentials
from .destinations import address_allowed, approved_origin, resolve
from .forms import InstanceForm
from .models import ControlLock, Daemon
from .tests import input_data


class MultiDaemonTests(TestCase):
    def setUp(self):
        lifecycle = patch('control.controller.close_old_connections')
        lifecycle.start(); self.addCleanup(lifecycle.stop)
        ControlLock.objects.get_or_create(pk=1)
        self.admin = get_user_model().objects.create_superuser('multi-admin', password='multi-test-password')
        self.a = Daemon.objects.get()
        self.b = daemon_services.register(self.admin, 'Second host', 'https://second:9443')

    def instance(self, daemon, **values):
        form = InstanceForm(input_data(daemon=str(daemon.pk), **values))
        self.assertTrue(form.is_valid(), form.errors)
        return services.save_instance(self.admin, form.cleaned_data)

    def status(self, sequence=0):
        return {'api_version': 2, 'boot_id': str(uuid4()), 'sequence': sequence, 'controller_id': None}

    def test_explicit_assignment_and_host_local_reservations(self):
        self.assertFalse(InstanceForm(input_data()).is_valid())
        first = self.instance(self.a)
        second = self.instance(self.b, name='Second VPN')  # same port and pool
        self.assertNotEqual(first.daemon_id, second.daemon_id)
        with self.assertRaises(ValidationError):
            self.instance(self.a, name='Collision')
        form = InstanceForm.for_instance(first, input_data(daemon=str(self.b.pk)))
        self.assertTrue(form.is_valid(), form.errors)
        with self.assertRaises(ValidationError):
            services.save_instance(self.admin, form.cleaned_data, first.pk)

    def test_sequences_tombstones_and_failures_are_per_daemon(self):
        first = self.instance(self.a)
        second = self.instance(self.b, name='Second VPN')
        services.instance_action(self.admin, first.pk, 'retire')
        a = controller.snapshot(self.status(), self.a)
        b = controller.snapshot(self.status(), self.b)
        self.assertEqual([x['manifest']['instance_id'] for x in a['instances']], [str(first.pk)])
        self.assertEqual(a['instances'][0]['manifest']['desired_state'], 'deleted')
        self.assertEqual([x['manifest']['instance_id'] for x in b['instances']], [str(second.pk)])
        controller.snapshot(self.status(), self.a)
        self.a.refresh_from_db(); self.b.refresh_from_db()
        self.assertEqual((self.a.sequence, self.b.sequence), (2, 1))
        controller.unavailable(controller.DeliveryError('invalid_configuration', second.pk), self.a)
        second.refresh_from_db(); self.b.refresh_from_db()
        self.assertEqual(second.runtime_error, '')
        self.assertEqual(self.b.error, '')
        with self.assertRaises(controller.DeliveryError):
            controller.snapshot(self.status(5), self.b)

    def test_cross_daemon_observation_rejected(self):
        self.instance(self.a)
        self.instance(self.b, name='Second VPN')
        a = controller.snapshot(self.status(), self.a)
        b = controller.snapshot(self.status(), self.b)
        report = {**b, 'instances': [{'id': b['instances'][0]['manifest']['instance_id'],
            'accepted_revision': 1, 'applied_revision': 1, 'observed_state': 'running',
            'error': None, 'observed_at': None}]}
        with self.assertRaises(ValueError):
            controller.observe(report, b, self.a)
        self.assertEqual(a['sequence'], b['sequence'])

    def test_unconfirmed_boot_cannot_receive_delivery(self):
        with self.assertRaises(ValueError):
            controller.snapshot({**self.status(), 'trust_generation': 2}, self.a)
        self.a.provisioned, self.a.boot_id = True, uuid4()
        self.a.save()
        with self.assertRaises(ValueError):
            controller.snapshot(self.status(), self.a)

    def test_failed_daemon_does_not_prevent_other_worker(self):
        self.a.provisioned = self.b.provisioned = True
        self.a.save(); self.b.save()
        called = []
        def tick(transport):
            called.append(transport.daemon.pk)
            if transport.daemon.pk == self.a.pk:
                raise OSError('private exception must not be stored')
        with patch('control.credential_delivery.sync_daemon'), patch.object(controller, 'Transport', side_effect=lambda daemon: type('Peer', (), {'daemon': daemon})()), patch.object(controller, 'tick', side_effect=tick):
            controller.sync(self.a.pk)
            controller.sync(self.b.pk)
        self.assertEqual(called, [self.a.pk, self.b.pk])
        self.a.refresh_from_db(); self.b.refresh_from_db()
        self.assertTrue(self.a.error)
        self.assertNotIn('private exception', self.a.error)
        self.assertEqual(self.b.error, '')

    def test_replacement_requires_revocation_retirement_and_fencing(self):
        instance = self.instance(self.a)
        daemon_services.revoke(self.admin, self.a)
        self.a.refresh_from_db(); instance.refresh_from_db()
        self.assertTrue(self.a.revoked)
        self.assertEqual(instance.desired_state, 'stopped')
        self.assertEqual(self.a.generation, 2)
        with self.assertRaises(ValidationError):
            services.instance_action(self.admin, instance.pk, 'start')
        with self.assertRaises(ValidationError):
            daemon_services.register(self.admin, 'Replacement', self.a.origin, replaces=self.a, externally_fenced=True)
        services.instance_action(self.admin, instance.pk, 'retire')
        with self.assertRaises(ValidationError):
            daemon_services.register(self.admin, 'Replacement', self.a.origin, replaces=self.a)
        with self.assertRaises(ValidationError):
            daemon_services.register(self.admin, 'Bypass', self.a.origin)
        replacement = daemon_services.register(self.admin, 'Replacement', self.a.origin,
            replaces=self.a, externally_fenced=True)
        instance.refresh_from_db()
        self.assertEqual(instance.daemon_id, self.a.pk)
        self.assertEqual(replacement.replaces_id, self.a.pk)
        self.assertNotEqual(replacement.pk, self.a.pk)
        with self.assertRaises(ValueError):
            controller.snapshot(self.status(), self.a)

    def test_correct_only_unissued_registration(self):
        daemon_services.correct_unissued(self.admin, self.b, 'Corrected', 'https://corrected:9443')
        self.b.refresh_from_db()
        self.assertEqual(self.b.origin, 'https://corrected:9443')
        self.b.encrypted_identity = b'issued'
        self.b.save()
        with self.assertRaises(ValidationError):
            daemon_services.correct_unissued(self.admin, self.b, 'Wrong', self.b.origin)

    def test_daemon_pages_and_lifecycle_require_admin_and_csrf(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get('/administration/daemons/', secure=True), 'Second host')
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        path = f'/administration/daemons/{self.a.pk}/revoke/'
        self.assertEqual(strict.post(path, secure=True).status_code, 403)
        viewer = get_user_model().objects.create_user('multi-viewer')
        self.client.force_login(viewer)
        for path in ('/administration/daemons/', path):
            self.assertEqual(self.client.get(path, secure=True).status_code, 403)

    def test_destination_validation_and_resolution(self):
        with self.settings(CONTROL_ALLOWED_PORTS='443'):
            with self.assertRaises(ValueError):
                approved_origin('https://second:0')
        self.assertEqual(approved_origin('https://SECOND:9443'), 'https://second:9443')
        for origin in ('http://second:9443', 'https://second:443', 'https://user@second:9443',
                       'https://second:9443/path', 'https://second:9443/#bad', 'https://169.254.169.254:9443'):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                approved_origin(origin)
        for address in ('169.254.169.254', '127.0.0.1', '::1', '100.100.100.200', 'fd00:ec2::254', '8.8.8.8'):
            self.assertFalse(address_allowed(address), address)
        self.assertTrue(address_allowed('172.21.1.5'))
        with patch('socket.getaddrinfo', return_value=[(2, 1, 6, '', ('169.254.169.254', 9443))]):
            with self.assertRaises(ValueError):
                resolve(self.b.origin)


class EnrollmentFenceTests(TestCase):
    def setUp(self):
        lifecycle = patch('control.controller.close_old_connections')
        lifecycle.start(); self.addCleanup(lifecycle.stop)
        self.secret = base64.urlsafe_b64encode(os.urandom(32)).decode()
        root, _ = initialize(self.secret, lambda: initial_credentials('localhost'))
        self.override = self.settings(DATA_KEY=root)
        self.override.enable(); self.addCleanup(self.override.disable)
        self.env = patch.dict(os.environ, {'IANITORES_INIT_TOKEN': self.secret})
        self.env.start(); self.addCleanup(self.env.stop)
        self.a = Daemon.objects.get()
        self.b = Daemon.objects.create(name='Second', origin='https://second:9443')

    def request(self, daemon, token, boot=None, attempt=None):
        return self.client.post('/api/enroll/', {'daemon_id': str(daemon.pk),
            'boot_id': str(boot or uuid4()), 'enrollment_id': str(attempt or daemon.enrollment_id or uuid4())},
            content_type='application/json', secure=True, HTTP_AUTHORIZATION='Bearer ' + token)

    def test_distinct_tokens_cross_peer_and_boot_verification(self):
        issued_a = self.request(self.a, self.secret).json()
        issued_b = self.request(self.b, self.secret).json()
        self.assertTrue(issued_a['token'] != issued_b['token'], 'Unique tokens')
        self.a.refresh_from_db(); self.b.refresh_from_db()
        self.assertEqual(self.request(self.b, issued_a['token']).status_code, 403)
        boot = uuid4()
        with patch('control.controller.Transport') as transport:
            transport.return_value.last_address = '172.20.0.2'
            # An old live boot or wrong owner cannot confirm the requesting boot.
            transport.return_value.request.return_value = {'api_version': 2, 'boot_id': str(uuid4()), 'controller_id': None}
            self.assertEqual(self.request(self.a, issued_a['token'], boot).status_code, 409)
            self.a.refresh_from_db(); self.assertFalse(self.a.provisioned)
            transport.return_value.request.return_value = {'api_version': 2, 'boot_id': str(boot), 'controller_id': controller.identity()}
            self.assertEqual(self.request(self.a, issued_a['token'], boot).status_code, 200)
            transport.side_effect = OSError('unreachable')
            self.assertEqual(self.request(self.a, issued_a['token'], uuid4()).status_code, 409)
        self.assertEqual(self.request(self.a, self.secret).status_code, 403)
        self.a.refresh_from_db(); self.assertEqual(self.a.boot_id, boot)

    def test_previous_live_endpoint_blocks_changed_dns_boot(self):
        self.request(self.a, self.secret)
        self.a.refresh_from_db()
        self.a.provisioned, self.a.verified_address = True, '172.20.0.2'
        self.a.save()
        new_boot = uuid4()
        with patch('control.controller.Transport') as transport:
            transport.return_value.last_address = '172.20.0.3'
            transport.return_value.request.side_effect = [
                {'api_version': 2, 'boot_id': str(new_boot), 'controller_id': None},
                {'api_version': 2, 'boot_id': str(self.a.boot_id), 'controller_id': controller.identity()},
            ]
            self.assertEqual(self.request(self.a, decrypt(self.a.encrypted_identity)['token'], new_boot).status_code, 409)
        self.a.refresh_from_db()
        self.assertNotEqual(self.a.boot_id, new_boot)

    def test_shutdown_ack_is_recorded_only_for_requested_generation(self):
        self.request(self.a, self.secret)
        self.a.refresh_from_db()
        self.a.revoked, self.a.generation = True, 2
        self.a.save()
        with patch('control.controller.Transport') as transport:
            transport.return_value.request.return_value = {'revoked': True, 'generation': 1}
            controller.sync(self.a.pk)
            self.a.refresh_from_db(); self.assertFalse(self.a.shutdown_confirmed)
            transport.return_value.request.return_value = {'revoked': True, 'generation': 2}
            controller.sync(self.a.pk)
            self.a.refresh_from_db(); self.assertTrue(self.a.shutdown_confirmed)
        self.assertEqual(self.request(self.a, self.secret).status_code, 403)
