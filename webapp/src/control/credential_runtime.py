"""Atomic runtime exports and live browser verification, derived from the vault."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import shutil
from urllib.parse import urlsplit
from datetime import datetime
from django.utils import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from django.conf import settings

from .credential_store import data_cipher
from .crypto import decrypt
from .models import Installation

RUNTIME = Path('/run/ianitores/credentials')


def load():
    return json.loads(data_cipher(settings.DATA_KEY).decrypt(bytes(Installation.objects.get(pk=1).encrypted_credentials)))


def save(credentials):
    if load() == credentials:
        return
    Installation.objects.filter(pk=1).update(encrypted_credentials=data_cipher(settings.DATA_KEY).encrypt(
        json.dumps(credentials, sort_keys=True).encode()))


def pair(generation):
    return {'cert': generation.public_pem, 'key': decrypt(generation.encrypted_private)['key']}


def authority(generation):
    return {'ca_cert': generation.public_pem, 'ca_key': decrypt(generation.encrypted_private)['key']}


def combine(roots):
    # Same-key, same-subject reissuance needs explicit new pin distribution but
    # not two indistinguishable trust-store issuers. Prefer the replacement.
    values, seen = [], set()
    for pem in roots:
        for cert in x509.load_pem_x509_certificates(pem.encode()):
            key = (cert.subject.rfc4514_string(), cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
            if key not in seen:
                seen.add(key)
                values.append(cert.public_bytes(serialization.Encoding.PEM).decode())
    if not 1 <= len(values) <= 2:
        raise ValueError('Bounded trust set required')
    return ''.join(values)


def trust(credentials, purpose):
    roots = x509.load_pem_x509_certificates(credentials.get(purpose + '_trust', credentials[purpose + '_ca']['ca_cert']).encode())
    deadlines = credentials.get('retiring_' + purpose, {})
    return ''.join(root.public_bytes(serialization.Encoding.PEM).decode() for root in roots
        if root.fingerprint(hashes.SHA256()).hex() not in deadlines or
        timezone.now() < datetime.fromisoformat(deadlines[root.fingerprint(hashes.SHA256()).hex()]))


def export(root, credentials):
    values = {'data.key': root, 'browser-ca.crt': trust(credentials, 'browser').encode(),
        'browser.crt': credentials['browser']['cert'].encode(), 'browser.key': credentials['browser']['key'].encode(),
        'control-ca.crt': (trust(credentials, 'control') + credentials.get('control_crl', '')).encode(),
        'controller.crt': credentials['controller']['cert'].encode(), 'controller.key': credentials['controller']['key'].encode()}
    digest = hashlib.sha256(b''.join(name.encode() + b'\0' + value for name, value in sorted(values.items()))).hexdigest()
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(RUNTIME, 0o700)
    with (RUNTIME / 'export.lock').open('a') as lock:
        os.chmod(RUNTIME / 'export.lock', 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        directory = RUNTIME / ('generation-' + digest)
        if not directory.exists():
            pending = Path(tempfile.mkdtemp(prefix='pending-', dir=RUNTIME))
            try:
                for name, value in values.items():
                    fd = os.open(pending / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(value)
                        stream.flush()
                        os.fsync(stream.fileno())
                descriptor = os.open(pending, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                os.rename(pending, directory)
            finally:
                if pending.exists():
                    shutil.rmtree(pending)
        elif any((directory / name).read_bytes() != value for name, value in values.items()):
            raise ValueError('Incomplete runtime generation')
        temporary = RUNTIME / 'current.pending'
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(directory.name, target_is_directory=True)
        os.replace(temporary, RUNTIME / 'current')
        for name in values:
            target = RUNTIME / name
            if target.is_symlink() and os.readlink(target) == 'current/' + name:
                continue
            temporary = RUNTIME / (name + '.pending')
            temporary.unlink(missing_ok=True)
            temporary.symlink_to('current/' + name)
            os.replace(temporary, target)
        descriptor = os.open(RUNTIME, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return digest


def prune():
    """Only derived tmpfs generations; never database or daemon operator state."""
    if not (RUNTIME / 'current').is_symlink():
        return
    with (RUNTIME / 'export.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = (RUNTIME / 'current').resolve()
        root = RUNTIME.resolve()
        for path in RUNTIME.iterdir():
            if (path.name.startswith(('generation-', 'pending-')) and path.is_dir() and not path.is_symlink()
                    and path.resolve().parent == root and path.resolve() != current):
                shutil.rmtree(path)


def reload_browser(credentials):
    export(settings.DATA_KEY, credentials)
    # Apache's parent PID belongs to this supervised container/UID. SIGUSR1 is
    # graceful reload; new contexts are loaded without terminating active work.
    pid = int(Path('/run/ianitores/apache.pid').read_text())
    os.kill(pid, signal.SIGUSR1)


def verify_browser(credentials):
    hostname = urlsplit(settings.PUBLIC_URL).hostname
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    roots = trust(credentials, 'browser')
    if roots:
        context.load_verify_locations(cadata=roots)
    expected = x509.load_pem_x509_certificate(credentials['browser']['cert'].encode()).fingerprint(hashes.SHA256())
    with socket.create_connection(('127.0.0.1', 8443), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as connection:
            actual = x509.load_der_x509_certificate(connection.getpeercert(binary_form=True)).fingerprint(hashes.SHA256())
    if actual != expected:
        raise ValueError('Browser replacement is not yet served')


def client_context(credentials):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    roots = trust(credentials, 'control')
    if roots:
        context.load_verify_locations(cadata=roots)
    with tempfile.TemporaryDirectory(prefix='ianitores-client-', dir=RUNTIME if RUNTIME.exists() else None) as directory:
        path = Path(directory)
        for name, value in (('cert', credentials['controller']['cert']), ('key', credentials['controller']['key'])):
            fd = os.open(path / name, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(value)
        context.load_cert_chain(path / 'cert', path / 'key')
        if credentials.get('control_crl'):
            trust_path = path / 'trust'
            trust_path.write_text(roots + credentials['control_crl'])
            trust_path.chmod(0o600)
            context.load_verify_locations(cafile=str(trust_path))
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return context
