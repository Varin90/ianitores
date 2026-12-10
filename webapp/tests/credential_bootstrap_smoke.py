"""Run inside a disposable webapp container with private /tmp and /run tmpfs."""
import base64
import os
from pathlib import Path
import subprocess
import sys


def main():
    os.environ['IANITORES_MAIN_SECRET'] = base64.urlsafe_b64encode(os.urandom(32)).decode()
    os.environ['IANITORES_SQLITE_PATH'] = '/tmp/credential-bootstrap.sqlite3'
    os.environ['DJANGO_SETTINGS_MODULE'] = 'ianitores.settings'
    os.environ.pop('IANITORES_DATA_KEY_FILE', None)
    for _ in range(2):
        subprocess.run([sys.executable, '-m', 'ianitores.bootstrap'], check=True)
    import django
    django.setup()
    from django.contrib.auth import get_user_model
    from django.test import Client
    from control.models import CertificateAuthority, CredentialGeneration
    if CertificateAuthority.objects.count() != 2 or CredentialGeneration.objects.count() != 5:
        raise AssertionError('Bootstrap must retain the same inventory on restart')
    runtime = Path('/run/ianitores/credentials')
    if any((p.stat().st_mode & 0o777) != 0o600 for p in runtime.rglob('*') if p.is_file()):
        raise AssertionError('Runtime credentials require private permissions')
    user = get_user_model().objects.create_superuser('smoke-admin', password=None)
    client = Client()
    client.force_login(user)
    response = client.get('/administration/cas/', secure=True, HTTP_HOST='localhost')
    if response.status_code != 200 or b'CA Management' not in response.content or b'PRIVATE KEY' in response.content:
        raise AssertionError('Expected administrator-only public certificate inventory')
    print('PASS: real vault bootstrap/restart, unchanged inventory, private runtime files and CA page')

    from control.credential_lifecycle import request_action
    from control.models import CredentialJob
    from django.utils import timezone
    from datetime import timedelta
    from uuid import uuid4
    credential = CertificateAuthority.objects.get(scope='browser').credentials.get(purpose='ca')
    job = request_action(user, credential.pk, 'rotate-key', request_id=uuid4(),
        expected_generation=credential.desired_id, expected_policy=credential.authority.policy.revision)
    CredentialJob.objects.filter(pk=job.pk).update(deadline=timezone.now() - timedelta(seconds=1))
    command = [sys.executable, '-m', 'ianitores.credential_recovery', '--job', str(job.pk)]
    before = CredentialGeneration.objects.count()
    env = dict(os.environ, IANITORES_MAIN_SECRET=base64.urlsafe_b64encode(os.urandom(32)).decode())
    wrong = subprocess.run(command, env=env, capture_output=True)
    if wrong.returncode == 0 or CredentialGeneration.objects.count() != before:
        raise AssertionError('Offline recovery must authenticate the existing vault before mutation')
    subprocess.run(command, check=True)
    job.refresh_from_db()
    if not job.emergency or job.rollout.phase != 'switch' or not job.rollout.configured:
        raise AssertionError('Expected replacement-only recovery staged before web listener starts')
    subprocess.run([sys.executable, '-m', 'ianitores.bootstrap'], check=True)
    print('PASS: offline recovery authenticates MAIN_SECRET, rejects wrong input and restarts on replacement trust')


if __name__ == '__main__':
    main()
