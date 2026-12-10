"""Short-lived DB bootstrap process; never starts an HTTP listener."""
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit


RUNTIME = Path('/run/ianitores/credentials')


def export(root, credentials):
    from control import credential_runtime
    credential_runtime.RUNTIME = RUNTIME
    return credential_runtime.export(root, credentials)


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.parse_args()
    os.umask(0o077)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'ianitores.bootstrap_settings'
    import django
    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from control.credential_store import initialize, secret_bytes
    from control.deployment_pki import initial_credentials, validate_credentials
    secret = os.environ['IANITORES_MAIN_SECRET']
    secret_bytes(secret)
    if settings.DATABASES['default']['ENGINE'] == 'django.db.backends.sqlite3':
        Path(settings.DATABASES['default']['NAME']).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    call_command('migrate', interactive=False, verbosity=0)
    hostname = urlsplit(settings.PUBLIC_URL).hostname
    root, credentials = initialize(secret, lambda: initial_credentials(hostname))
    from control.credential_inventory import synchronize
    # This isolated process has already authenticated the vault. Allow the shared
    # staging signer to use its root without importing normal runtime settings.
    settings.DATA_KEY = root
    synchronize(root, credentials)
    from control.credential_delivery import initialize_runtime
    credentials = initialize_runtime()
    from control.credential_scheduler import run_due
    run_due()
    from control.credential_delivery import prepare_startup
    credentials = prepare_startup()
    validate_credentials(credentials, hostname)
    export(root, credentials)


if __name__ == '__main__':
    try:
        import fcntl
        RUNTIME.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (RUNTIME.parent / 'bootstrap.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            main()
    except Exception:
        # Crypto/DB exceptions can contain secrets. Never print their body.
        import sys
        print('Credential bootstrap failed; verify input, database and runtime permissions.', file=sys.stderr)
        sys.exit(1)
