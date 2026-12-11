"""Normal settings consume an already initialized runtime data root."""
from .base_settings import *

DATA_KEY = Path('/run/ianitores/credentials/data.key').read_bytes()
if len(DATA_KEY) != 32:
    raise ValueError('Data encryption key must contain exactly 32 random bytes')
SECRET_KEY = hmac.new(DATA_KEY, b'ianitores-django-signing-v1', hashlib.sha256).hexdigest()
