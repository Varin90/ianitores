"""Import existing signed identities without changing them; persist future policy."""
import json
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from .crypto import decrypt, encrypt
from .models import (AuditEvent, ControlLock, Installation, Instance, Daemon,
                     CertificateAuthority, CredentialPolicy, ManagedCredential, CredentialGeneration)
from .credential_policy import POLICY_FIELDS


def signed_metadata(public_pem, *, crl=False):
    obj = (x509.load_pem_x509_crl if crl else x509.load_pem_x509_certificate)(public_pem.encode())
    start = obj.last_update_utc if crl else obj.not_valid_before_utc
    end = obj.next_update_utc if crl else obj.not_valid_after_utc
    if end is None or end <= start:
        raise ValidationError('Invalid signed validity interval.')
    result = {'issuer': obj.issuer.rfc4514_string(), 'fingerprint_sha256': obj.fingerprint(hashes.SHA256()).hex(),
              'valid_from': start.isoformat(), 'valid_until': end.isoformat(),
              'lifetime_seconds': (end - start).total_seconds(),
              'renew_at': (end - (end - start) / 4).isoformat(),
              'signature_algorithm': obj.signature_algorithm_oid.dotted_string}
    if crl:
        try:
            result['crl_number'] = obj.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        except x509.ExtensionNotFound:
            result['crl_number'] = None
        result['revoked_serials'] = [format(item.serial_number, 'x') for item in obj]
    else:
        key = obj.public_key()
        result.update(subject=obj.subject.rfc4514_string(), serial=format(obj.serial_number, 'x'),
                      key_algorithm=('EC ' + key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__),
                      key_bits=getattr(key, 'key_size', None), sans=[])
        try:
            san = obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            result['sans'] = [str(n.value) for n in san]
        except x509.ExtensionNotFound:
            pass
        try:
            result['extended_key_usage'] = [v.dotted_string for v in obj.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
        except x509.ExtensionNotFound:
            result['extended_key_usage'] = []
    return result


def lifetime_status(metadata, now=None):
    """Time-dependent values are computed, never cached as stale DB percentages."""
    now = now or timezone.now()
    start, end = (datetime.fromisoformat(metadata[k]) for k in ('valid_from', 'valid_until'))
    remaining = (end - now).total_seconds()
    return {'remaining_seconds': remaining,
            'remaining_percent': max(0, min(100, 100 * remaining / (end - start).total_seconds())),
            'due': now >= datetime.fromisoformat(metadata['renew_at']),
            'expired': now >= end, 'not_yet_valid': now < start}


def ensure_authority(scope, instance=None, sans=()):
    owner = f'instance:{instance.pk}' if instance else scope
    authority, _ = CertificateAuthority.objects.get_or_create(owner_key=owner, defaults={'scope': scope, 'instance': instance})
    if authority.schema_version != 1 or (authority.policy_id and authority.policy.schema_version != 1):
        raise ValidationError('Unsupported credential inventory version.')
    if authority.policy_id is None:
        policy = CredentialPolicy(authority=authority, revision=1, approved_sans=sorted(set(sans)))
        policy.full_clean()
        policy.save()
        authority.policy = policy
        authority.save(update_fields=['policy'])
    return authority


def record(authority, purpose, owner, public_pem, private=None, issuer=None, *, root=None, revoked_at=None,
           select_desired=True, state='current', revocation_reason=''):
    metadata = signed_metadata(public_pem, crl=purpose == 'crl')
    obj = (x509.load_pem_x509_crl if purpose == 'crl' else x509.load_pem_x509_certificate)(public_pem.encode())
    if purpose == 'ca':
        obj.verify_directly_issued_by(obj)
        if not obj.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValidationError('Authority certificate must have CA constraints.')
    if issuer:
        ca = x509.load_pem_x509_certificate(issuer.public_pem.encode())
        if purpose == 'crl':
            if obj.issuer != ca.subject or not obj.is_signature_valid(ca.public_key()):
                raise ValidationError('Invalid CRL issuer.')
        else:
            obj.verify_directly_issued_by(ca)
    if private:
        key = serialization.load_pem_private_key(private.encode(), password=None)
        public = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if public(key.public_key()) != public(obj.public_key()):
            raise ValidationError('Credential key does not match certificate.')
    credential, _ = ManagedCredential.objects.get_or_create(authority=authority, purpose=purpose, owner_key=owner)
    generation = next((g for g in credential.generations.all()
                       if g.metadata['fingerprint_sha256'] == metadata['fingerprint_sha256'] and
                       (purpose != 'browser' or g.public_pem == public_pem)), None)
    if generation is None:
        previous = credential.generations.order_by('-number').first()
        generation = CredentialGeneration.objects.create(credential=credential, number=(previous.number + 1 if previous else 1),
            issuer=issuer, policy=authority.policy, public_pem=public_pem,
            encrypted_private=encrypt({'key': private}, root=root) if private else None, metadata=metadata, state=state)
    if revoked_at and generation.revoked_at is None:
        generation.revoked_at, generation.state = revoked_at, 'revoked'
        generation.revocation_reason = revocation_reason
        generation.save(update_fields=['revoked_at', 'state', 'revocation_reason'])
    if select_desired and credential.desired_id != generation.pk:
        credential.desired = generation
        credential.save(update_fields=['desired'])
    if select_desired:
        from .models import CredentialRenewal
        renewal, created = CredentialRenewal.objects.get_or_create(credential=credential,
            defaults={'base': generation, 'due_at': datetime.fromisoformat(metadata['renew_at'])})
        if not created and renewal.base_id != generation.pk:
            renewal.base, renewal.due_at = generation, datetime.fromisoformat(metadata['renew_at'])
            renewal.state, renewal.job, renewal.attempts, renewal.error_code = 'scheduled', None, 0, ''
            renewal.last_attempt, renewal.last_checked = None, None
            renewal.next_check = timezone.now()
            renewal.save()
    # active stays unknown until a later lifecycle delivery step verifies a consumer.
    return generation


def inventory_instance(instance, *, root=None):
    material = decrypt(instance.encrypted_pki, root=root)
    authority = ensure_authority('instance', instance)
    ca = record(authority, 'ca', str(instance.pk), material['ca_cert'], material['ca_key'], root=root)
    record(authority, 'vpn-server', str(instance.pk), material['server_cert'], material['server_key'], ca, root=root)
    record(authority, 'crl', str(instance.pk), material['crl'], issuer=ca, root=root)
    for device in instance.devices.all():
        certificate = x509.load_pem_x509_certificate(device.certificate.encode())
        issuer = ca
        try:
            certificate.verify_directly_issued_by(x509.load_pem_x509_certificate(ca.public_pem.encode()))
        except Exception:
            for generation in authority.credentials.get(purpose='ca').generations.order_by('-number'):
                try:
                    certificate.verify_directly_issued_by(x509.load_pem_x509_certificate(generation.public_pem.encode()))
                    issuer = generation
                    break
                except Exception:
                    continue
        record(authority, 'vpn-device', str(device.pk), device.certificate, issuer=issuer, root=root,
               revoked_at=device.revoked_at, revocation_reason=device.revocation_reason)
    return authority


def inventory_daemon(daemon, *, root=None):
    if not daemon.encrypted_identity:
        return
    authority = CertificateAuthority.objects.filter(owner_key='control').first()
    if authority is None:
        return
    ca = authority.credentials.get(purpose='ca').desired
    identity = decrypt(daemon.encrypted_identity, root=root)
    record(authority, 'daemon', str(daemon.pk), identity['cert'], identity['key'], ca, root=root)


@transaction.atomic
def synchronize(root=None, credentials=None):
    """Backfill after vault unlock, including encrypted DBs created before 0008."""
    from .credential_store import data_cipher
    ControlLock.objects.select_for_update().get(pk=1)
    root = settings.DATA_KEY if root is None else root
    installation = Installation.objects.filter(pk=1).first()
    if installation:
        if credentials is None:
            credentials = json.loads(data_cipher(root).decrypt(bytes(installation.encrypted_credentials)))
        for scope, purpose in (('browser', 'browser'), ('control', 'controller')):
            material = credentials[scope + '_ca']
            sans = signed_metadata(credentials['browser']['cert'])['sans'] if scope == 'browser' else ()
            authority = ensure_authority(scope, sans=sans)
            ca = record(authority, 'ca', scope, material['ca_cert'], material['ca_key'], root=root)
            pair = credentials[purpose]
            existing = ManagedCredential.objects.filter(authority=authority, purpose=purpose).first()
            external = existing and existing.generations.filter(source__in=('upload', 'path'),
                metadata__fingerprint_sha256=signed_metadata(pair['cert'])['fingerprint_sha256']).exists()
            record(authority, purpose, purpose, pair['cert'], pair['key'], None if external else ca, root=root)
        for daemon in Daemon.objects.exclude(encrypted_identity=None):
            inventory_daemon(daemon, root=root)
    for instance in Instance.objects.all():
        inventory_instance(instance, root=root)


@transaction.atomic
def configure(actor, authority_id, values, expected_revision):
    if not actor.is_active or not actor.is_superuser:
        raise PermissionDenied
    ControlLock.objects.select_for_update().get(pk=1)
    authority = CertificateAuthority.objects.select_related('policy').get(pk=authority_id)
    if authority.policy.revision != expected_revision:
        raise ValidationError('Policy changed; reload before saving.')
    if set(values) != set(POLICY_FIELDS):
        raise ValidationError('Invalid policy fields.')
    policy = CredentialPolicy(authority=authority, revision=expected_revision + 1, **values)
    policy.full_clean()
    if authority.scope == 'browser':
        from urllib.parse import urlsplit
        required = {urlsplit(settings.PUBLIC_URL).hostname}
        nodes = Daemon.objects.filter(revoked=False)
        for node in nodes:
            if not node.provisioned or not node.encrypted_identity:
                required.update(authority.policy.approved_sans)
                continue
            origin = decrypt(node.encrypted_identity).get('management_url')
            if not origin:
                required.update(authority.policy.approved_sans)
            else:
                required.add(urlsplit(origin).hostname)
        if not required.issubset(policy.approved_sans):
            raise ValidationError('Names used by the browser or a saved daemon origin must remain until its explicit origin transition completes.')
    policy.save()
    authority.policy = policy
    authority.save(update_fields=['policy'])
    AuditEvent.objects.create(actor=actor, actor_name=actor.username, action='ca.policy.updated', target=str(authority.pk))
    return policy
