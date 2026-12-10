import hashlib
import hmac
import os
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent
DEBUG = False
PUBLIC_URL = os.getenv("IANITORES_PUBLIC_URL", "https://localhost:8443").rstrip("/")
origin = urlsplit(PUBLIC_URL)
if origin.scheme != "https" or not origin.hostname or origin.path or origin.query or origin.fragment or origin.username:
    raise ValueError("IANITORES_PUBLIC_URL must be an HTTPS origin")
INSTALLATION_HOSTS = [origin.hostname, "localhost", "127.0.0.1", "webapp"]
# ApprovedBrowserHosts enforces the installation names plus currently signed
# managed browser SANs, before redirects/authentication. Django parses syntax.
ALLOWED_HOSTS = ['*']
CSRF_TRUSTED_ORIGINS = [PUBLIC_URL]
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                  "django.contrib.messages", "control"]
MIDDLEWARE = ["control.middleware.ApprovedBrowserHosts", "control.middleware.ManagementStateGate", "django.middleware.security.SecurityMiddleware", "django.contrib.sessions.middleware.SessionMiddleware",
              "django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware",
              "django.contrib.auth.middleware.AuthenticationMiddleware", "django.contrib.messages.middleware.MessageMiddleware",
              "django.middleware.clickjacking.XFrameOptionsMiddleware", "control.middleware.PrivateResponses"]
ROOT_URLCONF = "ianitores.urls"
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True,
              "OPTIONS": {"context_processors": ["django.template.context_processors.request",
                         "django.contrib.auth.context_processors.auth", "django.contrib.messages.context_processors.messages",
                         "control.context.shell"]}}]
WSGI_APPLICATION = "ianitores.wsgi.application"
driver = os.getenv("IANITORES_DB_DRIVER", "sqlite")
if driver == "sqlite":
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": os.getenv("IANITORES_SQLITE_PATH", "/var/lib/ianitores/ianitores.sqlite3"),
                            "OPTIONS": {"timeout": 20, "transaction_mode": "IMMEDIATE"}}}
elif driver == "mysql":
    host, port = os.getenv("IANITORES_MYSQL_HOST", "mysql:3306").rsplit(":", 1)
    DATABASES = {"default": {"ENGINE": "django.db.backends.mysql", "HOST": host, "PORT": int(port),
                            "NAME": os.getenv("IANITORES_MYSQL_DATABASE", "ianitores"),
                            "USER": os.getenv("IANITORES_MYSQL_USER", "ianitores"),
                            "PASSWORD": Path(os.environ["IANITORES_MYSQL_PASSWORD_FILE"]).read_text().strip(),
                            "OPTIONS": {"charset": "utf8mb4", "init_command": "SET sql_mode='STRICT_TRANS_TABLES'"}}}
else:
    raise ValueError("Unsupported database driver")
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
AUTH_PASSWORD_VALIDATORS = [{"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
                            {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
                            {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
                            {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"}]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher", "django.contrib.auth.hashers.PBKDF2PasswordHasher"]
LOGIN_URL = "/login/"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
SESSION_COOKIE_AGE = 8 * 60 * 60
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Strict"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_SSL_REDIRECT = True
SECURE_REDIRECT_EXEMPT = [r"^health/$"]
SECURE_HSTS_SECONDS = 3600
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
USE_TZ = True
TIME_ZONE = "UTC"
LANGUAGE_CODE = "en-us"
DATA_UPLOAD_MAX_MEMORY_SIZE = 256 * 1024
DATA_UPLOAD_MAX_NUMBER_FIELDS = 300
STATIC_URL = "/static/"
ALLOWED_UDP_PORTS = os.getenv("IANITORES_ALLOWED_UDP_PORTS", "1194-1203")
DAEMON_DELIVERY_ENABLED = os.getenv("IANITORES_DAEMON_DELIVERY", "0") == "1"
DAEMON_URL = os.getenv("IANITORES_DAEMON_URL", "https://openvpn:9443")
CONTROL_ALLOWED_NETWORKS = os.getenv('IANITORES_CONTROL_ALLOWED_NETWORKS', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7')
CONTROL_ALLOWED_PORTS = os.getenv('IANITORES_CONTROL_ALLOWED_PORTS', '9443')
DAEMON_CA = os.getenv("IANITORES_CONTROL_CA_FILE", "/run/secrets/control_ca")
DAEMON_CERT = os.getenv("IANITORES_CONTROL_CERT_FILE", "/run/secrets/webapp_client_cert")
DAEMON_KEY = os.getenv("IANITORES_CONTROL_KEY_FILE", "/run/secrets/webapp_client_key")
LOGGING = {"version": 1, "disable_existing_loggers": False,
           "handlers": {"null": {"class": "logging.NullHandler"}},
           "loggers": {"django.request": {"handlers": ["null"], "propagate": False},
                       "django.security": {"handlers": ["null"], "propagate": False}}}
