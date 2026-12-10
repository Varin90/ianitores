"""One staging signer for manual jobs and the later automatic scheduler."""
from datetime import timedelta
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.core.exceptions import ValidationError
from django.utils import timezone

from .crypto import decrypt
from . import pki


def key_for(generation):
    if not generation.encrypted_private:
        raise ValidationError('This operation requires a retained signing/private key.')
    return serialization.load_pem_private_key(decrypt(generation.encrypted_private)['key'].encode(), password=None)


def certificate(base, issuer, policy, *, rotate=False, replacement_public_key=None):
    old = x509.load_pem_x509_certificate(base.public_pem.encode())
    is_ca = base.credential.purpose == 'ca'
    key = None if replacement_public_key is not None else ec.generate_private_key(ec.SECP256R1()) if rotate else (
        key_for(base) if base.encrypted_private else None)
    public_key = replacement_public_key if replacement_public_key is not None else key.public_key() if key else old.public_key()
    if is_ca:
        signing_key, issuer_name, issuer_end = key, old.subject, None
    else:
        ca = x509.load_pem_x509_certificate(issuer.public_pem.encode())
        signing_key, issuer_name, issuer_end = key_for(issuer), ca.subject, ca.not_valid_after_utc
    now = timezone.now()
    days = policy.ca_days if is_ca else {
        'vpn-device': policy.device_days, 'vpn-server': policy.server_days,
    }.get(base.credential.purpose, policy.deployment_days)
    end = now + timedelta(days=days)
    if issuer_end:
        end = min(end, issuer_end)
    if end <= now + timedelta(seconds=policy.rollout_seconds + policy.overlap_seconds + 660):
        raise ValidationError('Renew the issuer first; insufficient validity remains for rollout.')
    cn = old.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    subject = pki.subject_name(cn, policy.subject)
    if is_ca:
        serials = [x509.NameAttribute(NameOID.SERIAL_NUMBER, str(uuid4()))] if rotate else old.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
        subject = x509.Name([*subject, *serials])
        issuer_name = subject
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name)
               .public_key(public_key).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(end))
    for extension in old.extensions:
        if isinstance(extension.value, (x509.SubjectKeyIdentifier, x509.AuthorityKeyIdentifier)):
            continue
        if isinstance(extension.value, x509.SubjectAlternativeName) and base.credential.purpose == 'browser':
            # Only the validated approved set can extend an existing browser identity.
            import ipaddress
            names = []
            for name in policy.approved_sans:
                try:
                    names.append(x509.IPAddress(ipaddress.ip_address(name)))
                except ValueError:
                    names.append(x509.DNSName(name))
            builder = builder.add_extension(x509.SubjectAlternativeName(names), extension.critical)
        else:
            builder = builder.add_extension(extension.value, extension.critical)
    builder = (builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), False))
    return pki.pem(builder.sign(signing_key, hashes.SHA256())), pki.private(key) if key else None


def crl(base, issuer, policy, revoked):
    ca = x509.load_pem_x509_certificate(issuer.public_pem.encode())
    now = timezone.now()
    end = min(now + timedelta(days=policy.crl_days), ca.not_valid_after_utc)
    if end <= now:
        raise ValidationError('The issuer has expired; replace it before rebuilding the CRL.')
    number = 1
    entries = {}
    # Even cancelled staged generations cannot erase known revocations or reuse
    # an already issued CRL number. Keep history across issuer replacement too.
    from .models import CredentialGeneration
    history = CredentialGeneration.objects.filter(credential__authority=issuer.credential.authority,
                                                   credential__purpose='crl')
    for generation in history:
        old = x509.load_pem_x509_crl(generation.public_pem.encode())
        number = max(number, (generation.metadata.get('crl_number') or 0) + 1)
        entries.update({item.serial_number: item for item in old})
    for generation in revoked:
        serial = int(generation.metadata['serial'], 16)
        if serial not in entries:
            entry = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(generation.revoked_at)
            reason = generation.revocation_reason or 'unspecified'
            entry = entry.add_extension(x509.CRLReason(getattr(x509.ReasonFlags, reason)), False)
            entries[serial] = entry.build()
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
               .last_update(now - timedelta(seconds=1)).next_update(end)
               .add_extension(x509.CRLNumber(number), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False))
    for item in sorted(entries.values(), key=lambda value: value.serial_number):
        builder = builder.add_revoked_certificate(item)
    return pki.pem(builder.sign(key_for(issuer), hashes.SHA256()))
