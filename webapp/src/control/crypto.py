import base64
import hashlib
import hmac
import json

from cryptography.fernet import Fernet
from django.conf import settings


def cipher(root=None):
    return Fernet(base64.urlsafe_b64encode(hmac.new(settings.DATA_KEY if root is None else root, b"ianitores-database-v1", hashlib.sha256).digest()))


def encrypt(value, *, root=None):
    return cipher(root).encrypt(json.dumps(value, sort_keys=True).encode())


def decrypt(value, *, root=None):
    return json.loads(cipher(root).decrypt(bytes(value)))
