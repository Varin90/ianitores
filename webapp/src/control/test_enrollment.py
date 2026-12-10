import base64
import os
from unittest.mock import patch
from uuid import uuid4
from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.conf import settings
from .credential_store import initialize
from .deployment_pki import initial_credentials
from .models import Daemon


class EnrollmentTests(TestCase):
    def setUp(self):
        secret = base64.urlsafe_b64encode(os.urandom(32)).decode()
        root, _ = initialize(secret, lambda: initial_credentials('localhost'))
        self.settings_context = self.settings(DATA_KEY=root)
        self.settings_context.enable()
        self.addCleanup(self.settings_context.disable)
        self.environment = patch.dict(os.environ, {'IANITORES_INIT_TOKEN': secret})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.secret = secret
        Daemon.objects.all().delete()
        self.probe = patch('control.enrollment.probe', return_value='172.20.0.2')
        self.probe.start()
        self.addCleanup(self.probe.stop)
        self.client = Client(enforce_csrf_checks=True)
        self.daemon = Daemon.objects.create(name='test', origin=settings.DAEMON_URL)
        self.body = {'daemon_id': str(self.daemon.id), 'enrollment_id': str(uuid4()), 'boot_id': str(uuid4())}

    def request(self, token, body=None, secure=True):
        return self.client.post('/api/enroll/', body or self.body, content_type='application/json',
                                secure=secure, HTTP_AUTHORIZATION='Bearer ' + token)

    def test_confirm_disables_bootstrap_and_restart_retains_unique_token(self):
        response = self.request(self.secret)
        self.assertEqual(response.status_code, 200)
        issued = response.json()
        self.assertEqual(self.request(self.secret).json(), issued)
        self.assertEqual(self.request(issued['token']).status_code, 200)
        self.assertEqual(self.request(self.secret).status_code, 403)
        self.body['boot_id'] = str(uuid4())
        self.assertEqual(self.request(issued['token']).status_code, 200)
        self.assertEqual(self.request(self.secret).status_code, 403)

    def test_wrong_token_identity_revocation_and_cleartext_rejected(self):
        self.assertEqual(self.request('wrong').status_code, 403)
        self.assertNotEqual(self.request(self.secret, secure=False).status_code, 200)
        issued = self.request(self.secret).json()
        self.body['enrollment_id'] = str(uuid4())
        self.assertEqual(self.request(self.secret).status_code, 403)
        self.assertEqual(self.request(issued['token']).status_code, 403)
        self.daemon.revoked = True
        self.daemon.save()
        self.assertEqual(self.request(issued['token']).status_code, 403)

    def test_registration_requires_admin_and_csrf(self):
        self.assertEqual(self.client.post('/administration/daemon/register/', secure=True).status_code, 403)
        viewer = get_user_model().objects.create_user('viewer')
        client = Client()
        client.force_login(viewer)
        self.assertEqual(client.post('/administration/daemon/register/', secure=True).status_code, 403)
