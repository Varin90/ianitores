"""Disposable settings for tests executed inside the project container."""
import os
from pathlib import Path
import tempfile

_temporary = tempfile.TemporaryDirectory(prefix="ianitores-web-tests-")
_key = Path(_temporary.name) / "test-key"
_key.write_bytes(os.urandom(32))
os.environ["IANITORES_DATA_KEY_FILE"] = str(_key)
os.environ.setdefault("IANITORES_SQLITE_PATH", str(Path(_temporary.name) / "database.sqlite3"))
from .settings import *

ALLOWED_HOSTS = ["testserver", "localhost", "127.0.0.1"]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
if os.getenv("IANITORES_TEST_DATABASE"):
    DATABASES["default"]["TEST"] = {"NAME": os.environ["IANITORES_TEST_DATABASE"]}
