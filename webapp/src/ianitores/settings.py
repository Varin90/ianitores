"""Normal settings consume an already initialized runtime data root."""
from .base_settings import *

DATA_KEY = Path(os.getenv("IANITORES_DATA_KEY_FILE", "/run/ianitores/credentials/data.key")).read_bytes()
if len(DATA_KEY) != 32:
    raise ValueError("Data encryption key file must contain exactly 32 random bytes")
SECRET_KEY = hmac.new(DATA_KEY, b"ianitores-django-signing-v1", hashlib.sha256).hexdigest()
if "IANITORES_DATA_KEY_FILE" not in os.environ:
    DAEMON_CA = "/run/ianitores/credentials/control-ca.crt"
    DAEMON_CERT = "/run/ianitores/credentials/controller.crt"
    DAEMON_KEY = "/run/ianitores/credentials/controller.key"
