"""HTTPS device handoff authenticated by the currently authorized certificate key.

No session/INIT_TOKEN authenticates this API. A nonce and signed canonical request
bind the device, operation and CSR/target; a CSR also proves possession of its key.
"""
import base64
import hashlib
import hmac
import json
import secrets
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .credential_lifecycle import (OPEN_STATES, identity_allowed, issuance_allowed, _cancel, _job, audit)
from .credential_inventory import record
from .credential_scheduler import issuer_needed
from .credential_signing import certificate
from .models import (ControlLock, DeviceCertificate, DeviceRenewalChallenge, LoginThrottle,
                     ManagedCredential, CredentialJob)


def canonical_proof(device_id, intent, body):
    values = {k: v for k, v in body.items() if k not in ('signature', 'installation_signature')}
    return b'ianitores-device-renewal-v1\n' + json.dumps(
        {'device_id': str(device_id), 'intent': intent, 'request': values}, sort_keys=True,
        separators=(',', ':'), ensure_ascii=True).encode()


def _reply(data, status=200):
    response = JsonResponse(data, status=status)
    response['Cache-Control'] = 'no-store'
    return response


def _limited(device_id):
    now = timezone.now()
    for key, limit in (('device-renewal', 512), ('device-renewal:' + str(device_id), 60)):
        bucket, _ = LoginThrottle.objects.get_or_create(fingerprint=key, defaults={'window_start': now})
        if now < bucket.window_start or now - bucket.window_start >= timedelta(minutes=1):
            bucket.window_start, bucket.attempts = now, 0
        bucket.attempts += 1
        bucket.save()
        if bucket.attempts > limit:
            return True
    return False


def _credential(device_id):
    device = DeviceCertificate.objects.select_related('instance__daemon').get(pk=device_id)
    credential = ManagedCredential.objects.select_related('desired__issuer', 'authority__policy').get(
        purpose='vpn-device', owner_key=str(device.pk), authority__instance=device.instance)
    identity_allowed(credential)
    issuance_allowed(credential.authority)
    base = credential.desired
    if not base or base.revoked_at or not base.issuer or base.issuer.revoked_at:
        raise ValueError('Revoked identity')
    now = timezone.now()
    cert = x509.load_pem_x509_certificate(base.public_pem.encode())
    ca = x509.load_pem_x509_certificate(base.issuer.public_pem.encode())
    cert.verify_directly_issued_by(ca)
    if any(not obj.not_valid_before_utc <= now < obj.not_valid_after_utc for obj in (cert, ca)):
        raise ValueError('Expired identity')
    return credential, cert


def _verify(key, encoded, payload):
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp256r1':
        raise ValueError('Unsupported proof key')
    if not isinstance(encoded, str) or len(encoded) > 256:
        raise ValueError('Invalid proof')
    key.verify(base64.b64decode(encoded, validate=True), payload, ec.ECDSA(hashes.SHA256()))


def _target(credential, generation_id=None):
    jobs = credential.jobs.filter(state__in=OPEN_STATES, target__revoked_at=None).exclude(target=None)
    if generation_id is not None:
        if type(generation_id) is not int:
            raise ValueError('Invalid target')
        jobs = jobs.filter(target_id=generation_id)
    job = jobs.select_related('target', 'base').order_by('-created_at').first()
    if job is None or job.base_id != credential.desired_id:
        raise ValueError('No valid pending certificate')
    cert = x509.load_pem_x509_certificate(job.target.public_pem.encode())
    if not cert.not_valid_before_utc <= timezone.now() < cert.not_valid_after_utc:
        raise ValueError('Pending certificate expired')
    return job


def _csr(credential, pem):
    if not isinstance(pem, str) or len(pem) > 4096:
        raise ValueError('Invalid CSR')
    csr = x509.load_pem_x509_csr(pem.encode())
    if not csr.is_signature_valid:
        raise ValueError('Invalid CSR signature')
    key = csr.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp256r1':
        raise ValueError('Unsupported CSR key')
    # CSR subject/extensions cannot select another device, issuer, SAN or purpose.
    # Identity attributes come exclusively from the existing managed certificate.
    public = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    request_key = 'csr:' + str(credential.desired_id) + ':' + hashlib.sha256(public).hexdigest()
    existing = CredentialJob.objects.filter(credential=credential, idempotency_key=request_key).first()
    if existing:
        if existing.state not in OPEN_STATES:
            raise ValueError('CSR operation is no longer pending')
        return _target(credential, existing.target_id)
    if issuer_needed(credential):
        raise ValueError('Issuer replacement must complete first')
    for job in credential.jobs.filter(state__in=OPEN_STATES):
        if job.parent_id:
            raise ValueError('A CA trust rollout must complete before changing a device key')
        _cancel(None, job)
    base = credential.desired
    pem, private = certificate(base, base.issuer, credential.authority.policy, replacement_public_key=key)
    if private is not None:
        raise ValueError('Device key must remain client-owned')
    target = record(credential.authority, 'vpn-device', credential.owner_key, pem, issuer=base.issuer,
                    select_desired=False, state='staged')
    return _job(None, credential, base, 'rotate-key', request_key, target=target)


@csrf_exempt
@require_POST
@transaction.atomic
def challenge(request, device_id):
    if not request.is_secure() or len(request.body) > 1024:
        return _reply({'error': 'Invalid device renewal request'}, 400)
    ControlLock.objects.select_for_update().get(pk=1)
    if _limited(device_id):
        return _reply({'error': 'Retry later'}, 429)
    try:
        body = json.loads(request.body)
        if set(body) != {'intent'} or body['intent'] not in ('fetch', 'csr', 'ack'):
            raise ValueError()
        _credential(device_id)
        now = timezone.now()
        # Challenges are transient replay fences, not credential/security history.
        DeviceRenewalChallenge.objects.filter(expires_at__lte=now).delete()
        if DeviceRenewalChallenge.objects.filter(device_id=device_id, used_at=None).count() >= 8:
            return _reply({'error': 'Retry later'}, 429)
        nonce = secrets.token_bytes(32)
        record = DeviceRenewalChallenge.objects.create(device_id=device_id, intent=body['intent'],
            nonce_hash=hashlib.sha256(nonce).digest(), expires_at=now + timedelta(minutes=5))
        return _reply({'challenge_id': str(record.pk), 'nonce': base64.b64encode(nonce).decode(),
                       'device_id': str(device_id), 'expires_at': record.expires_at.isoformat()})
    except Exception:
        return _reply({'error': 'Device renewal denied'}, 403)


@csrf_exempt
@require_POST
@transaction.atomic
def exchange(request, device_id, intent):
    if not request.is_secure() or len(request.body) > 16384 or intent not in ('fetch', 'csr', 'ack'):
        return _reply({'error': 'Invalid device renewal request'}, 400)
    ControlLock.objects.select_for_update().get(pk=1)
    if _limited(device_id):
        return _reply({'error': 'Retry later'}, 429)
    try:
        body = json.loads(request.body)
        fields = {'challenge_id', 'nonce', 'signature'}
        required = fields | ({'csr'} if intent == 'csr' else {'generation', 'installation_signature'} if intent == 'ack' else set())
        if not isinstance(body, dict) or set(body) != required:
            raise ValueError()
        credential, current = _credential(device_id)
        challenge = DeviceRenewalChallenge.objects.get(pk=body['challenge_id'], device_id=device_id, intent=intent, used_at=None)
        nonce = base64.b64decode(body['nonce'], validate=True)
        if (timezone.now() >= challenge.expires_at or not hmac.compare_digest(
                hashlib.sha256(nonce).digest(), bytes(challenge.nonce_hash))):
            raise ValueError()
        payload = canonical_proof(device_id, intent, body)
        _verify(current.public_key(), body['signature'], payload)
    except Exception:
        return _reply({'error': 'Device renewal denied'}, 403)
    challenge.used_at = timezone.now()
    challenge.save(update_fields=['used_at'])
    try:
        with transaction.atomic():
            job = _csr(credential, body['csr']) if intent == 'csr' else _target(credential, body.get('generation'))
            participant = job.participants.get(consumer='device:' + str(device_id))
            if intent == 'ack':
                target = x509.load_pem_x509_certificate(job.target.public_pem.encode())
                _verify(target.public_key(), body['installation_signature'], payload)
                participant.confirmed = job.target
                participant.acknowledged_at = timezone.now()
                participant.state = 'installation-reported'
            elif participant.acknowledged_at is None:
                participant.state = 'awaiting-installation'
            participant.last_attempt = timezone.now()
            participant.save()
            audit(None, 'device.installation-reported' if intent == 'ack' else 'device.certificate-delivered', job.pk)
            chain, issuer, seen = [], job.target.issuer, set()
            while issuer is not None:
                if issuer.pk in seen or len(seen) >= 16:
                    raise ValueError('Invalid chain')
                seen.add(issuer.pk)
                chain.append(issuer.public_pem)
                issuer = issuer.issuer
            if job.parent_id and job.parent.credential.purpose == 'ca' and job.base and job.base.issuer:
                # The client must trust the still-running old server while it
                # installs the replacement. Retirement is explicit and bounded.
                old = job.base.issuer.public_pem
                if old not in chain and not job.parent.emergency:
                    chain.append(old)
            return _reply({'generation': job.target_id, 'certificate': job.target.public_pem,
                'chain': ''.join(chain), 'status': participant.state, 'runtime_activation': 'unconfirmed'})
    except Exception:
        return _reply({'error': 'No usable pending renewal; check issuer rollout or client installation state'}, 409)
