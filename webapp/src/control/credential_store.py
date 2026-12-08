"""Installation vault, independent of application settings.DATA_KEY.

The caller runs migrations before entering this service. Initialization and key
rewrapping serialize on ControlLock; never recover decryption failures by resetting.
"""
import base64
import json
import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.db import transaction
from django.contrib.auth import get_user_model

from .models import ControlLock, Installation, Instance


def secret_bytes(value):
    try:
        raw = base64.b64decode(value, altchars=b'-_', validate=True)
        if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode() != value:
            raise ValueError()
        return raw
    except Exception:
        raise ValueError('MAIN_SECRET must be canonical URL-safe base64 of 32 random bytes') from None


def wrapping_cipher(secret, salt):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
               info=b'ianitores-installation-wrap-v1').derive(secret_bytes(secret))
    return Fernet(base64.urlsafe_b64encode(key))


def data_cipher(root):
    if len(root) != 32:
        raise ValueError('Invalid vault root')
    return Fernet(base64.urlsafe_b64encode(root))


def unlock(record, secret):
    if record.version != 1 or len(bytes(record.salt)) != 32:
        raise ValueError('Unsupported or corrupt installation vault')
    root = wrapping_cipher(secret, bytes(record.salt)).decrypt(bytes(record.wrapped_key))
    credentials = json.loads(data_cipher(root).decrypt(bytes(record.encrypted_credentials)))
    if not isinstance(credentials, dict):
        raise ValueError('Invalid credential payload')
    return root, credentials


@transaction.atomic
def initialize(secret, credential_factory):
    secret_bytes(secret)  # Reject invalid input before issuer side effects.
    ControlLock.objects.select_for_update().get(pk=1)
    record = Installation.objects.filter(pk=1).first()
    if record is not None:
        return unlock(record, secret)
    if Instance.objects.exists() or get_user_model().objects.exists():
        raise ValueError('Installation vault is missing from a populated database')
    root = os.urandom(32)
    cipher = data_cipher(root)
    credentials = credential_factory()
    if not isinstance(credentials, dict):
        raise ValueError('Credential factory must return a mapping')
    salt = os.urandom(32)
    Installation.objects.create(pk=1, salt=salt,
        wrapped_key=wrapping_cipher(secret, salt).encrypt(root),
        encrypted_credentials=cipher.encrypt(json.dumps(credentials, sort_keys=True).encode()))
    return root, credentials


@transaction.atomic
def rewrap(old_secret, new_secret):
    secret_bytes(new_secret)
    ControlLock.objects.select_for_update().get(pk=1)
    record = Installation.objects.get(pk=1)
    root, _ = unlock(record, old_secret)
    salt = os.urandom(32)
    record.salt = salt
    record.wrapped_key = wrapping_cipher(new_secret, salt).encrypt(root)
    record.save(update_fields=['salt', 'wrapped_key'])
