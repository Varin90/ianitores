"""Manual owner-token rotations; no certificate-derived token lifetime."""
from datetime import timedelta
import secrets

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from .crypto import decrypt, encrypt
from .credential_lifecycle import admin, audit
from .models import ControlLock, Daemon, PeerTokenRotation


@transaction.atomic
def rotate(actor, daemon_id, overlap=3600):
    admin(actor)
    if type(overlap) is not int or not 60 <= overlap <= 86400:
        raise ValidationError('Overlap must be between 60 and 86400 seconds.')
    ControlLock.objects.select_for_update().get(pk=1)
    daemon = Daemon.objects.get(pk=daemon_id, provisioned=True, revoked=False)
    rotation, _ = PeerTokenRotation.objects.get_or_create(daemon=daemon)
    if rotation.encrypted_pending:
        raise ValidationError('Rotation is pending. Restore owner connectivity and retry delivery.')
    if rotation.deadline and rotation.deadline > timezone.now():
        raise ValidationError('The previous bounded overlap has not ended.')
    rotation.generation += 1
    rotation.deadline = timezone.now() + timedelta(seconds=overlap)
    rotation.encrypted_pending = encrypt({'token': secrets.token_urlsafe(32)})
    rotation.confirmed_at, rotation.error_code = None, ''
    rotation.save()
    audit(actor, 'peer-token.staged', daemon.pk)
    return rotation


def sync(daemon_id):
    from .controller import Transport
    rotation = PeerTokenRotation.objects.filter(daemon_id=daemon_id, encrypted_pending__isnull=False).first()
    if rotation is None:
        return
    daemon = Daemon.objects.get(pk=daemon_id, provisioned=True, revoked=False)
    token = decrypt(rotation.encrypted_pending)['token']
    body = {'boot_id': str(daemon.boot_id), 'generation': rotation.generation,
            'token': token, 'deadline': rotation.deadline.isoformat()}
    try:
        # Try the pending token first: a previous response may have been lost.
        peer = Transport(daemon, lifecycle=True)
        peer.token = token
        try:
            report = peer.request('/v2/token')
        except Exception:
            Transport(daemon, lifecycle=True).request('/v2/token', body)
            report = peer.request('/v2/token')
        if report != {'generation': rotation.generation, 'boot_id': str(daemon.boot_id)}:
            raise ValueError('Unconfirmed token generation')
        with transaction.atomic():
            ControlLock.objects.select_for_update().get(pk=1)
            current = PeerTokenRotation.objects.get(pk=rotation.pk)
            daemon.refresh_from_db()
            if daemon.revoked or str(daemon.boot_id) != report['boot_id'] or current.generation != rotation.generation or not current.encrypted_pending:
                raise ValueError('Rotation superseded')
            identity = decrypt(daemon.encrypted_identity)
            identity['token'] = token
            daemon.encrypted_identity = encrypt(identity)
            daemon.save(update_fields=['encrypted_identity'])
            current.encrypted_pending, current.confirmed_at, current.error_code = None, timezone.now(), ''
            current.save()
            audit(None, 'peer-token.confirmed', daemon.pk)
    except Exception:
        PeerTokenRotation.objects.filter(pk=rotation.pk, encrypted_pending__isnull=False).update(error_code='delivery_unconfirmed')
        raise
