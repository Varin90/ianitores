"""Administrator registration, revocation and explicit replacement operations."""
from django.core.exceptions import ValidationError
from django.db import transaction
from .destinations import approved_origin
from .models import Daemon
from .services import audit, instance_action, lock


@transaction.atomic
def register(actor, name, origin, replaces=None, externally_fenced=False):
    lock()
    try:
        origin = approved_origin(origin)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None
    if Daemon.objects.filter(revoked=False).count() >= 8:
        raise ValidationError('At most eight active daemon registrations are supported.')
    if Daemon.objects.filter(revoked=False, origin=origin).exists():
        raise ValidationError('This origin already has an active registration.')
    if not replaces and Daemon.objects.filter(origin=origin, revoked=True).exists():
        raise ValidationError('Use explicit replacement for a previously registered origin.')
    if replaces:
        replaces.refresh_from_db()
        if not replaces.revoked or not (replaces.shutdown_confirmed or externally_fenced):
            raise ValidationError('Revoke the old registration and confirm shutdown or declare external fencing first.')
        if Daemon.objects.filter(replaces=replaces).exists():
            raise ValidationError('A replacement already exists.')
        if replaces.instances.exclude(desired_state='deleted').exists():
            raise ValidationError('Retire old instances before replacement. New instances require new identities and profiles.')
        if externally_fenced:
            replaces.externally_fenced = True
            replaces.save(update_fields=['externally_fenced'])
    daemon = Daemon.objects.create(name=name, origin=origin, replaces=replaces)
    audit(actor, 'daemon.replaced' if replaces else 'daemon.registered', daemon.id)
    return daemon


@transaction.atomic
def revoke(actor, daemon):
    lock()
    daemon.refresh_from_db()
    if not daemon.revoked:
        daemon.revoked = True
        daemon.generation += 1
        daemon.error = 'Revoked; remote shutdown unconfirmed'
        daemon.save()
        # Stop delivery immediately. Keep immutable assignments and all history.
        for instance in daemon.instances.exclude(desired_state='deleted'):
            instance_action(actor, instance.pk, 'stop')
        daemon.instances.update(observed_state='unknown', applied_revision=None,
            runtime_error='Daemon registration revoked; remote shutdown unconfirmed')
        audit(actor, 'daemon.revoked', daemon.id)


@transaction.atomic
def correct_unissued(actor, daemon, name, origin):
    lock()
    daemon.refresh_from_db()
    if daemon.revoked or daemon.encrypted_identity or daemon.provisioned:
        raise ValidationError('Issued/provisioned identity is pinned. Revoke and replace it explicitly.')
    try:
        origin = approved_origin(origin)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None
    if Daemon.objects.filter(origin=origin, revoked=False).exclude(pk=daemon.pk).exists():
        raise ValidationError('This origin already has an active registration.')
    daemon.name, daemon.origin = name, origin
    daemon.save(update_fields=['name', 'origin'])
    audit(actor, 'daemon.corrected', daemon.id)
