"""One-shot, existing-vault authenticated deployment operation."""
import argparse
import os


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('kind', choices=('main', 'init'))
    parser.add_argument('--phase', required=True, choices=('stage', 'commit', 'confirm', 'cancel'))
    parser.add_argument('--replacement-file', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'ianitores.bootstrap_settings'
    import django
    django.setup()
    from django.conf import settings
    from control.models import Installation
    from control.credential_store import unlock
    from control.secret_operations import read_secret, main_secret, init_token
    old = os.environ['IANITORES_MAIN_SECRET']
    settings.DATA_KEY = unlock(Installation.objects.get(pk=1), old)[0]
    replacement = read_secret(args.replacement_file)
    if args.kind == 'main':
        main_secret(old, replacement, args.phase)
    else:
        init_token(os.environ['IANITORES_INIT_TOKEN'], replacement, args.phase)
    print('Deployment secret operation recorded. Follow the coordinated restart and external retention procedure.')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        import sys
        print('Secret operation rejected; verify retained inputs, phase and existing vault.', file=sys.stderr)
        sys.exit(1)
