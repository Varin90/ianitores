"""Bounded local HTTPS imports. No external issuer keys or network fetching."""
from datetime import timedelta
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from . import credential_runtime as runtime
from .credential_inventory import record
from .credential_lifecycle import OPEN_STATES, _job, admin, audit
from .models import (BrowserCertificateSource, CertificateAuthority, ControlLock,
                     CredentialJob, CredentialParticipant, CredentialRollout, Daemon)

LIMIT = 256 * 1024
IMPORT_ROOT = Path('/etc/ianitores/https-import')
BLOCK = re.compile(rb'-----BEGIN ([A-Z0-9 ]+)-----\s*[A-Za-z0-9+/=\s]+-----END \1-----')


def required_names():
    names = {urlsplit(settings.PUBLIC_URL).hostname}
    from .crypto import decrypt
    authority = CertificateAuthority.objects.get(scope='browser')
    for node in Daemon.objects.filter(revoked=False):
        origin = decrypt(node.encrypted_identity).get('management_url') if node.encrypted_identity else None
        if origin:
            names.add(urlsplit(origin).hostname)
        else:
            names.update(authority.policy.approved_sans)
    return names


def validate(bundle, key_input=b'', *, names=None):
    """Return canonical leaf-first chain, PKCS8 key and explicit root trust."""
    try:
        if not bundle or len(bundle) + len(key_input) > LIMIT:
            raise ValueError()
        raw = BLOCK.finditer(bundle + b'\n' + key_input)
        if BLOCK.sub(b'', bundle + b'\n' + key_input).strip():
            raise ValueError()
        certs, keys = [], []
        for match in raw:
            kind = match.group(1)
            if kind == b'CERTIFICATE':
                certs.append(x509.load_pem_x509_certificate(match.group()))
            elif kind in (b'PRIVATE KEY', b'RSA PRIVATE KEY', b'EC PRIVATE KEY'):
                keys.append(serialization.load_pem_private_key(match.group(), password=None))
            else:
                raise ValueError()
        if not 1 <= len(certs) <= 8 or len(keys) != 1:
            raise ValueError()
        # A leaf-only input is accepted when the installation already knows its issuer.
        if len(certs) == 1:
            certs += x509.load_pem_x509_certificates(runtime.load()['browser_ca']['ca_cert'].encode())
        if len({c.fingerprint(hashes.SHA256()) for c in certs}) != len(certs):
            raise ValueError()
        leaf, key = certs[0], keys[0]
        public = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if public(leaf.public_key()) != public(key.public_key()):
            raise ValueError()
        now = timezone.now()
        for index, cert in enumerate(certs):
            if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
                raise ValueError()
            pub = cert.public_key()
            if not ((isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048) or
                    (isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name in ('secp256r1', 'secp384r1', 'secp521r1'))):
                raise ValueError()
            if cert.signature_hash_algorithm.name not in ('sha256', 'sha384', 'sha512'):
                raise ValueError()
            if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca != (index > 0):
                raise ValueError()
            if index < len(certs) - 1:
                cert.verify_directly_issued_by(certs[index + 1])
        certs[-1].verify_directly_issued_by(certs[-1])
        if ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError()
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in (required_names() if names is None else names):
            try:
                covered = ipaddress.ip_address(name) in sans.get_values_for_type(x509.IPAddress)
            except ValueError:
                covered = any(name == value or (value.startswith('*.') and name.split('.', 1)[-1] == value[2:]
                              and len(name.split('.')) == len(value.split('.'))) for value in sans.get_values_for_type(x509.DNSName))
            if not covered:
                raise ValueError()
        pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()
        chain, root = ''.join(map(pem, certs)), pem(certs[-1])
        # OpenSSL also enforces path lengths, CA key usages and critical extensions.
        with tempfile.TemporaryDirectory(prefix='https-validate-') as directory:
            path = Path(directory)
            (path / 'root').write_text(root)
            (path / 'chain').write_text(''.join(map(pem, certs[1:])))
            (path / 'leaf').write_text(pem(leaf))
            result = subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-auth_level', '2',
                '-CAfile', str(path / 'root'), '-no-CApath', '-no-CAstore', '-untrusted', str(path / 'chain'),
                str(path / 'leaf')], capture_output=True, timeout=5)
            if result.returncode:
                raise ValueError()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        return chain, private, root
    except Exception:
        raise ValidationError('Invalid HTTPS material: supply a valid leaf-first chain ending in its root and one matching unencrypted key, covering all management names.') from None


def read_path(value):
    """Walk using directory descriptors: no symlinks, special files or escapes."""
    path = Path(value)
    try:
        relative = path.relative_to(IMPORT_ROOT)
        if not relative.parts or any(p in ('.', '..') for p in relative.parts):
            raise ValueError()
        # Require the dedicated directory itself to be an explicitly read-only mount.
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        if not any(line.split()[4] == str(IMPORT_ROOT) and 'ro' in line.split()[5].split(',') for line in mounts):
            raise ValueError()
        fd = os.open(IMPORT_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in relative.parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            child = os.open(relative.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(child, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError()
                data = stream.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ValueError()
                return data
        finally:
            os.close(fd)
    except Exception:
        raise ValidationError('Certificate paths must be regular files under the read-only /etc/ianitores/https-import mount, without symlinks.') from None


def select_source(actor, mode, *, bundle=b'', key=b'', certificate_path='', key_path='', automatic=False, recovery=False):
    if not automatic and not (recovery and actor is None):
        admin(actor)
    if mode not in ('internal', 'upload', 'path'):
        raise ValidationError('Unsupported HTTPS source.')
    if mode == 'path':
        bundle = read_path(certificate_path)
        key = read_path(key_path) if key_path else b''
    if mode == 'internal':
        from .deployment_pki import issue
        credentials = runtime.load()
        pair = issue(credentials['browser_ca'], required_names())
        bundle = (pair['cert'] + credentials['browser_ca']['ca_cert']).encode()
        key = pair['key'].encode()
    chain, private, trust = validate(bundle, key)
    with transaction.atomic():
        ControlLock.objects.select_for_update().get(pk=1)
        source, _ = BrowserCertificateSource.objects.get_or_create(pk=1)
        if automatic and (source.mode != mode or source.certificate_path != certificate_path or source.key_path != key_path):
            return None
        authority = CertificateAuthority.objects.select_related('policy').get(scope='browser')
        if authority.blocked_at:
            raise ValidationError('Browser authority is blocked; resolve its security decision first.')
        credential = authority.credentials.select_related('desired').get(purpose='browser')
        # Recheck names under the same lock used by enrollment and origin changes.
        validate(chain.encode(), private.encode())
        from .credential_delivery import fingerprint
        digest = fingerprint(chain)
        pending = CredentialJob.objects.filter(credential__authority=authority, state__in=OPEN_STATES)
        if recovery:
            if pending.exclude(action='import').exists():
                raise ValidationError('Resolve the existing CA security operation before source recovery.')
            for old in pending:
                old.state, old.error_code = 'cancelled', ''
                old.save(update_fields=['state', 'error_code', 'updated_at'])
                audit(actor, 'https-source.recovery-superseded', old.pk)
            pending = pending.all()
        if pending.exists():
            existing = pending.filter(action='import', target__public_pem=chain).first()
            if existing and source.mode == mode:
                source.certificate_path = certificate_path if mode == 'path' else ''
                source.key_path = key_path if mode == 'path' else ''
                source.error_code, source.last_checked = '', timezone.now()
                source.save()
                audit(actor, 'https-source.checked', mode)
                return existing
            raise ValidationError('Finish or explicitly recover the pending browser rollout before importing another source.')
        job = None
        if recovery or not (credential.desired and credential.desired.public_pem == chain):
            generation = record(authority, 'browser', credential.owner_key, chain, private,
                                issuer=authority.credentials.get(purpose='ca').desired if mode == 'internal' else None,
                                select_desired=False, state='staged')
            if generation.revoked_at:
                raise ValidationError('A retired certificate cannot be imported again.')
            generation.source = mode
            generation.save(update_fields=['source'])
            job = _job(actor, credential, credential.desired, 'import', str(uuid4()), target=generation, emergency=recovery)
            CredentialParticipant.objects.get_or_create(job=job, consumer='operator-browser-trust', defaults={'state': 'awaiting-trust'})
            for node in Daemon.objects.filter(revoked=False).exclude(encrypted_identity=None):
                CredentialParticipant.objects.get_or_create(job=job, consumer='daemon:' + str(node.pk), defaults={'state': 'awaiting-trust'})
            CredentialRollout.objects.create(job=job, phase='switch' if recovery else 'trust',
                previous_browser_trust=runtime.trust(runtime.load(), 'browser'), replacement_browser_trust=trust)
        source.mode, source.certificate_path, source.key_path = mode, certificate_path if mode == 'path' else '', key_path if mode == 'path' else ''
        source.fingerprint, source.error_code, source.last_checked = digest, '', timezone.now()
        source.next_check = timezone.now() + timedelta(seconds=60)
        source.save()
        audit(actor, 'https-source.selected', mode)
        return job


def poll():
    source = BrowserCertificateSource.objects.filter(pk=1, mode='path', next_check__lte=timezone.now()).first()
    if not source:
        return
    # Reserve one polling interval; no file IO or crypto inside the transaction.
    if not BrowserCertificateSource.objects.filter(pk=1, next_check=source.next_check).update(next_check=timezone.now() + timedelta(seconds=60)):
        return
    try:
        select_source(None, 'path', certificate_path=source.certificate_path, key_path=source.key_path, automatic=True)
    except Exception:
        BrowserCertificateSource.objects.filter(pk=1, mode='path', certificate_path=source.certificate_path,
            key_path=source.key_path).update(error_code='replacement_unavailable', last_checked=timezone.now())
