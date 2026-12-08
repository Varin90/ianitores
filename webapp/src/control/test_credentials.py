import base64
import os
from unittest.mock import Mock

from cryptography.fernet import InvalidToken
from django.test import TestCase

from .credential_store import initialize, rewrap, secret_bytes
from .models import Installation


def secret():
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


class VaultTests(TestCase):
    def test_initialization_and_restart_preserve_root_and_credentials(self):
        key = secret()
        factory = Mock(return_value={'private': 'private-material'})
        first = initialize(key, factory)
        self.assertEqual(initialize(key, factory), first)
        factory.assert_called_once()
        record = Installation.objects.get()
        self.assertNotIn(b'private-material', bytes(record.encrypted_credentials))
        self.assertNotIn(first[0], bytes(record.wrapped_key))

    def test_wrong_secret_never_reinitializes(self):
        key = secret()
        initialize(key, lambda: {'private': 'material'})
        before = bytes(Installation.objects.get().wrapped_key)
        issuer = Mock()
        with self.assertRaises(InvalidToken):
            initialize(secret(), issuer)
        issuer.assert_not_called()
        self.assertEqual(bytes(Installation.objects.get().wrapped_key), before)


    def test_issuer_failure_rolls_back(self):
        def fail():
            raise RuntimeError('interrupted')
        with self.assertRaises(RuntimeError):
            initialize(secret(), fail)
        self.assertFalse(Installation.objects.exists())
        initialize(secret(), lambda: {})

    def test_rotation_preserves_data_and_identity(self):
        old, new = secret(), secret()
        expected = initialize(old, lambda: {'private': 'material'})
        record = Installation.objects.get()
        identity, encrypted = record.identity, bytes(record.encrypted_credentials)
        rewrap(old, new)
        self.assertEqual(initialize(new, Mock()), expected)
        record.refresh_from_db()
        self.assertEqual(record.identity, identity)
        self.assertEqual(bytes(record.encrypted_credentials), encrypted)
        with self.assertRaises(InvalidToken):
            initialize(old, Mock())

    def test_corruption_and_version_fail_closed(self):
        key = secret()
        initialize(key, lambda: {})
        Installation.objects.update(encrypted_credentials=b'corrupt')
        with self.assertRaises(InvalidToken):
            initialize(key, Mock())
        Installation.objects.update(version=2)
        with self.assertRaises(ValueError):
            initialize(key, Mock())

    def test_main_secret_validation_and_failed_rotation_leave_state_unchanged(self):
        for value in ('', 'password', 'a' * 44):
            with self.assertRaises(ValueError):
                secret_bytes(value)
        key = secret()
        initialize(key, lambda: {})
        before = bytes(Installation.objects.get().wrapped_key)
        with self.assertRaises(ValueError):
            rewrap(key, 'password')
        self.assertEqual(bytes(Installation.objects.get().wrapped_key), before)

