"""Offline source replacement authenticated by the retained external vault input."""
import argparse
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('upload', 'path', 'internal'), required=True)
    parser.add_argument('--certificate', default='')
    parser.add_argument('--key', default='')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'ianitores.bootstrap_settings'
    import django
    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from control.credential_store import initialize, secret_bytes
    from control import credential_runtime as runtime
    from control.browser_source import select_source, LIMIT
    from control.credential_delivery import _advance_db
    secret = os.environ['IANITORES_MAIN_SECRET']
    secret_bytes(secret)
    call_command('migrate', interactive=False, verbosity=0)
    def missing():
        raise ValueError('Recovery requires an existing installation')
    root, _ = initialize(secret, missing)
    settings.DATA_KEY = root
    def bounded(path):
        with Path(path).open('rb') as stream:
            return stream.read(LIMIT + 1)
    job = select_source(None, args.mode, recovery=True,
        bundle=bounded(args.certificate) if args.mode == 'upload' else b'',
        key=bounded(args.key) if args.mode == 'upload' and args.key else b'',
        certificate_path=args.certificate if args.mode == 'path' else '',
        key_path=args.key if args.mode == 'path' else '')
    _advance_db(job.pk)
    runtime.export(root, runtime.load())
    print('Replacement-only HTTPS recovery staged. Install public trust and restart the webapp; unreachable peers may require explicit replacement.')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        import sys
        print('HTTPS source recovery failed. Verify the retained vault secret, source material and existing rollout.', file=sys.stderr)
        sys.exit(1)
