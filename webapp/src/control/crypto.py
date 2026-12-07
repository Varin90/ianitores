import base64
import hashlib
import hmac
import json

from cryptography.fernet import Fernet
from django.conf import settings


def cipher():
    return Fernet(base64.urlsafe_b64encode(hmac.new(settings.DATA_KEY, b"ianitores-database-v1", hashlib.sha256).digest()))


def encrypt(value):
    return cipher().encrypt(json.dumps(value, sort_keys=True).encode())


def decrypt(value):
    return json.loads(cipher().decrypt(bytes(value)))
