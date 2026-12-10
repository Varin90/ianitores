"""Offline, MAIN_SECRET-authenticated recovery; never changes daemon ownership."""
import argparse
import os


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--job', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'ianitores.bootstrap_settings'
    import django
    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from control.credential_store import initialize, secret_bytes
    from control.credential_inventory import synchronize
    from control.credential_delivery import recover_rollout, _advance_db
    from control import credential_runtime as runtime
    value = os.environ['IANITORES_MAIN_SECRET']
    secret_bytes(value)
    call_command('migrate', interactive=False, verbosity=0)
    def missing():
        raise ValueError('Recovery requires an existing installation')
    root, credentials = initialize(value, missing)
    settings.DATA_KEY = root
    synchronize(root, credentials)
    job = recover_rollout(args.job)
    _advance_db(job.pk)
    credentials = runtime.load()
    from urllib.parse import urlsplit
    from control.deployment_pki import validate_credentials
    validate_credentials(credentials, urlsplit(settings.PUBLIC_URL).hostname)
    runtime.export(root, credentials)
    print('Replacement-only recovery staged. Restart the webapp and install replacement public trust where required.')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        import sys
        print('Credential recovery failed; verify vault input, operation and retained ownership. No bootstrap fallback was opened.', file=sys.stderr)
        sys.exit(1)
