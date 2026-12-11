"""Explicit registered-origin enrollment; bootstrap cannot replace an owner."""
import hmac
import json
import os
import secrets
from datetime import timedelta
from urllib.parse import urlsplit
from uuid import UUID

from django.conf import settings
from django.db import transaction
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .credential_store import secret_bytes
from .crypto import decrypt, encrypt
from .deployment_pki import issue
from .models import ControlLock, Daemon, Installation, LoginThrottle
from django.utils import timezone


@transaction.atomic
def prepare(request):
    # No cookies or browser sessions authenticate this endpoint.
    if not request.is_secure() or len(request.body) > 4096:
        return JsonResponse({'error': 'Invalid enrollment'}, status=400)
    ControlLock.objects.select_for_update().get(pk=1)
    now = timezone.now()
    bucket, _ = LoginThrottle.objects.get_or_create(fingerprint='daemon-enrollment', defaults={'window_start': now})
    if now - bucket.window_start > timedelta(minutes=1):
        bucket.window_start, bucket.attempts = now, 0
    bucket.attempts += 1
    bucket.save()
    if bucket.attempts > 512:
        return JsonResponse({'error': 'Retry later'}, status=429)
    try:
        body = json.loads(request.body)
        if set(body) != {'daemon_id', 'enrollment_id', 'boot_id'}:
            raise ValueError()
        daemon = Daemon.objects.get(pk=UUID(body['daemon_id']), revoked=False)
        attempt, boot = UUID(body['enrollment_id']), UUID(body['boot_id'])
    except (ValueError, TypeError, KeyError, Daemon.DoesNotExist):
        return JsonResponse({'error': 'Invalid enrollment'}, status=403)
    peer_bucket, _ = LoginThrottle.objects.get_or_create(fingerprint='daemon:' + str(daemon.pk), defaults={'window_start': now})
    if now - peer_bucket.window_start > timedelta(minutes=1):
        peer_bucket.window_start, peer_bucket.attempts = now, 0
    peer_bucket.attempts += 1
    peer_bucket.save()
    if peer_bucket.attempts > 60:
        return JsonResponse({'error': 'Retry later'}, status=429)
    supplied = request.headers.get('Authorization', '')
    if daemon.encrypted_identity:
        identity = decrypt(daemon.encrypted_identity)
        from .models import PeerTokenRotation
        rotation = PeerTokenRotation.objects.filter(daemon=daemon, encrypted_pending__isnull=False).first()
        if rotation:
            pending_token = decrypt(rotation.encrypted_pending)['token']
            if hmac.compare_digest(supplied.encode(), ('Bearer ' + pending_token).encode()):
                identity['token'] = pending_token
        if hmac.compare_digest(supplied.encode(), ('Bearer ' + identity['token']).encode()):
            if daemon.enrollment_id != attempt:
                return JsonResponse({'error': 'Identity mismatch'}, status=403)
            return daemon.pk, attempt, boot, identity['token']
        if daemon.provisioned or daemon.enrollment_id != attempt:
            return JsonResponse({'error': 'Already paired'}, status=403)
    initial = os.getenv('IANITORES_INIT_TOKEN', '')
    try:
        secret_bytes(initial)
    except ValueError:
        return JsonResponse({'error': 'Enrollment unavailable'}, status=503)
    if not hmac.compare_digest(supplied.encode(), ('Bearer ' + initial).encode()):
        return JsonResponse({'error': 'Enrollment denied'}, status=403)
    if not daemon.encrypted_identity:
        # Signing material is loaded from the encrypted vault using runtime root;
        # MAIN_SECRET is absent from Apache's environment.
        from .credential_store import data_cipher
        vault_record = Installation.objects.get(pk=1)
        credentials = json.loads(data_cipher(settings.DATA_KEY).decrypt(bytes(vault_record.encrypted_credentials)))
        from .credential_inventory import ensure_authority, inventory_daemon, record
        authority = ensure_authority('control')
        from .credential_lifecycle import issuance_allowed
        from django.core.exceptions import ValidationError
        try:
            issuance_allowed(authority)
            from .models import CredentialJob
            from .credential_lifecycle import OPEN_STATES
            from django.db.models import Q
            if CredentialJob.objects.filter(Q(credential__purpose='ca') | Q(action='import'), credential__authority__scope__in=('browser', 'control'),
                    state__in=OPEN_STATES).exclude(action='refresh-crl').exists():
                raise ValidationError('Deployment CA transition in progress')
        except ValidationError:
            return JsonResponse({'error': 'Control CA issuance is blocked'}, status=503)
        record(authority, 'ca', 'control', credentials['control_ca']['ca_cert'], credentials['control_ca']['ca_key'])
        policy = authority.policy
        pair = issue(credentials['control_ca'], [urlsplit(daemon.origin).hostname],
                     days=policy.deployment_days, subject=policy.subject)
        identity = {**pair, 'ca': credentials['control_ca']['ca_cert'],
                    'client_id': 'ianitores-webapp', 'token': secrets.token_urlsafe(32),
                    'daemon_id': str(daemon.id), 'trust_generation': daemon.trust_generation,
                    'management_url': 'https://' + request.get_host()}
        daemon.enrollment_id, daemon.boot_id = attempt, boot
        daemon.encrypted_identity = encrypt(identity)
        daemon.save()
        inventory_daemon(daemon)
    identity.setdefault('trust_generation', daemon.trust_generation)
    response = JsonResponse({k: v for k, v in identity.items() if k != 'management_url'})
    response['Cache-Control'] = 'no-store'
    return response


def probe(daemon, boot, token=None):
    from .controller import Transport, identity
    transport = Transport(daemon, allow_pending=True)
    if token:
        transport.token = token
    report = transport.request('/v2/status')
    allowed_trust = {daemon.trust_generation}
    if daemon.encrypted_credential_pending:
        pending = decrypt(daemon.encrypted_credential_pending)['body']['credentials']
        if (report.get('credentials') or {}).get('digest') == pending['digest']:
            allowed_trust.add(pending['revision'] + 1)
    if (report.get('api_version') != 2 or report.get('boot_id') != str(boot) or
            report.get('trust_generation', 1) not in allowed_trust or
            report.get('controller_id') not in (None, identity())):
        raise ValueError('Approved endpoint does not serve the requested owner/boot')
    if daemon.provisioned and daemon.boot_id != boot and daemon.verified_address:
        try:
            previous = Transport(daemon, allow_pending=True, address=daemon.verified_address).request('/v2/status')
        except (OSError, ValueError):
            previous = None
        if previous is not None and (previous.get('boot_id') != str(boot) or
                previous.get('trust_generation', 1) not in allowed_trust):
            raise ValueError('Another live boot remains at the previously verified endpoint')
    return transport.last_address


@csrf_exempt
@require_POST
def enroll(request):
    prepared = prepare(request)
    if isinstance(prepared, JsonResponse):
        return prepared
    ident, attempt, boot, token = prepared
    daemon = Daemon.objects.get(pk=ident)
    prior = (daemon.boot_id, daemon.provisioned, daemon.verified_address)
    # No database lock is held during HTTPS verification. The live approved
    # endpoint must demonstrate this exact boot with issued mTLS and unique token.
    try:
        address = probe(daemon, boot, token)
    except Exception:
        return JsonResponse({'error': 'Approved endpoint or boot not verified'}, status=409)
    with transaction.atomic():
        ControlLock.objects.select_for_update().get(pk=1)
        daemon.refresh_from_db()
        from .models import PeerTokenRotation
        rotation = PeerTokenRotation.objects.filter(daemon=daemon, encrypted_pending__isnull=False).first()
        tokens = [decrypt(daemon.encrypted_identity)['token']]
        if rotation:
            tokens.append(decrypt(rotation.encrypted_pending)['token'])
        if (daemon.revoked or daemon.enrollment_id != attempt or
                not any(hmac.compare_digest(candidate, token) for candidate in tokens)):
            return JsonResponse({'error': 'Registration changed'}, status=409)
        if (daemon.boot_id, daemon.provisioned, daemon.verified_address) not in (prior, (boot, True, address)):
            return JsonResponse({'error': 'Concurrent boot confirmation; retry verification'}, status=409)
        daemon.provisioned, daemon.boot_id = True, boot
        daemon.verified_address = address
        daemon.save(update_fields=['provisioned', 'boot_id', 'verified_address'])
    response = JsonResponse({'confirmed': True})
    response['Cache-Control'] = 'no-store'
    return response
