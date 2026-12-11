import argparse
from datetime import datetime, timedelta, timezone
import getpass
import ipaddress
import json
import os
from pathlib import Path
import sys
import signal
import subprocess
import time
import urllib.request


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Ianitores Apache/Django webapp")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve")
    sub.add_parser("healthcheck")
    sub.add_parser("controller")
    recovery = sub.add_parser('recover-credentials')
    recovery.add_argument('--job', required=True)
    source_recovery = sub.add_parser('recover-https-source')
    source_recovery.add_argument('--mode', choices=('upload', 'path', 'internal'), required=True)
    source_recovery.add_argument('--certificate', default='')
    source_recovery.add_argument('--key', default='')
    secret_operation = sub.add_parser('rotate-deployment-secret')
    secret_operation.add_argument('kind', choices=('main', 'init'))
    secret_operation.add_argument('--phase', required=True, choices=('stage', 'commit', 'confirm', 'cancel'))
    secret_operation.add_argument('--replacement-file', required=True)
    admin = sub.add_parser("bootstrap-admin")
    admin.add_argument("--username", required=True)
    admin.add_argument("--password-file", type=Path)
    inspect = sub.add_parser("inspect-bundle")
    inspect.add_argument("--instance", required=True)
    management = sub.add_parser("manage")
    management.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.command == 'recover-https-source':
            subprocess.run([sys.executable, '-m', 'ianitores.https_source_recovery', '--mode', args.mode,
                            '--certificate', args.certificate, '--key', args.key], check=True)
            return
        if args.command == 'recover-credentials':
            subprocess.run([sys.executable, '-m', 'ianitores.credential_recovery', '--job', args.job], check=True)
            return
        if args.command == 'rotate-deployment-secret':
            subprocess.run([sys.executable, '-m', 'ianitores.secret_operations', args.kind,
                            '--phase', args.phase, '--replacement-file', args.replacement_file], check=True)
            return
        if args.command == "healthcheck":
            with urllib.request.urlopen("http://127.0.0.1:8080/health/", timeout=3) as response:
                sys.exit(0 if response.status == 200 and json.load(response).get("ready") is True else 1)
        if "IANITORES_MAIN_SECRET" in os.environ:
            subprocess.run([sys.executable, "-m", "ianitores.bootstrap"], check=True)
            os.environ.pop("IANITORES_MAIN_SECRET")
        else:
            # Controller inherits the initialized runtime, not the main secret.
            # A fresh serve/admin invocation must authenticate the vault itself.
            if args.command != "controller" and not (args.command == "manage" and
                    os.getenv("DJANGO_SETTINGS_MODULE") == "testsettings"):
                raise ValueError("IANITORES_MAIN_SECRET is required")
        import django
        django.setup()
        from django.core.management import call_command
        if args.command == "manage":
            from django.core.management import execute_from_command_line
            execute_from_command_line(["ianitores-webapp", *args.args])
        elif args.command == "controller":
            import fcntl
            from control.controller import run
            with Path("/run/ianitores/controller.lock").open("a") as controller_lock:
                fcntl.flock(controller_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                run()
        elif args.command == "bootstrap-admin":
            from django.contrib.auth import get_user_model, password_validation
            from django.db import transaction
            from control.models import ControlLock
            from control.services import audit
            call_command("migrate", interactive=False, verbosity=0)
            password = args.password_file.read_text().rstrip("\r\n") if args.password_file else getpass.getpass("Administrator password: ")
            User = get_user_model()
            user = User(username=args.username, is_superuser=True, is_staff=True)
            user.full_clean(exclude=["password", "last_login"])
            password_validation.validate_password(password, user)
            with transaction.atomic():
                ControlLock.objects.select_for_update().get(pk=1)
                if User.objects.filter(is_superuser=True).exists():
                    raise ValueError("An administrator already exists; use Administration to add accounts")
                user.set_password(password)
                user.save()
                audit(user, "account.bootstrapped", user.username)
            print("Administrator created; no default credentials are installed.")
        elif args.command == "inspect-bundle":
            from control import bundles
            from control.models import Instance
            instance = Instance.objects.get(pk=args.instance)
            bundle = instance.bundles.first()
            files = bundles.inspect(bundle)
            print(bundles.manifest_json(bundle))
            print(files.get("server.conf", "Deletion tombstone: no runtime files"))
            print("Private key contents omitted.")
        else:
            state = Path(os.getenv("IANITORES_SQLITE_PATH", "/var/lib/ianitores/ianitores.sqlite3")).parent
            if os.getenv("IANITORES_DB_DRIVER", "sqlite") == "sqlite":
                state.mkdir(parents=True, exist_ok=True, mode=0o700)
            call_command("migrate", interactive=False, verbosity=1)
            from control.models import LoginThrottle
            LoginThrottle.objects.filter(window_start__lt=datetime.now(timezone.utc) - timedelta(days=1)).delete()
            call_command("clearsessions", verbosity=0)
            from django.conf import settings
            commands = [["/usr/sbin/apache2", "-f", "/etc/ianitores/apache.conf", "-D", "FOREGROUND"]]
            # The controller also stages certificate renewals when VPN delivery
            # is disabled. Its daemon network workers honor that flag separately.
            commands.append(["/usr/local/bin/ianitores-webapp", "controller"])
            children = []
            stopped = False
            def stop(*_):
                nonlocal stopped
                stopped = True
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, stop)
            failed = False
            try:
                for command in commands:
                    children.append(subprocess.Popen(command))
                while not stopped:
                    if any(child.poll() is not None for child in children):
                        failed = True
                        break
                    time.sleep(0.2)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.terminate()
                for child in children:
                    try:
                        child.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            if failed:
                raise RuntimeError("Apache or controller exited unexpectedly")
    except Exception as exc:
        # Do not log exception bodies from crypto, DB or form libraries.
        print(f"Webapp command failed ({type(exc).__name__}); check settings, secret files, permissions and command arguments.", file=sys.stderr)
        sys.exit(1)
