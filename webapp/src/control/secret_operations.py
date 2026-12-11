"""Offline deployment operations; external inputs are never retained in the DB."""
import hmac
import os
import stat

from django.db import transaction

from .credential_store import secret_bytes, unlock, wrapping_cipher, rewrap
from .credential_lifecycle import audit
from .models import ControlLock, Installation, SecretOperation


def read_secret(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('A regular replacement input file is required')
        value = stream.read(128).decode().rstrip('\r\n')
    secret_bytes(value)
    return value


@transaction.atomic
def main_secret(old, new, phase):
    secret_bytes(new)
    ControlLock.objects.select_for_update().get(pk=1)
    record = Installation.objects.get(pk=1)
    root, _ = unlock(record, old)
    operation, _ = SecretOperation.objects.get_or_create(kind='main', defaults={'state': 'none'})
    if phase == 'stage':
        if hmac.compare_digest(old, new):
            raise ValueError('A different replacement is required')
        if operation.state == 'staged':
            raise ValueError('Finish or cancel the staged operation first')
        salt = os.urandom(32)
        operation.salt = salt
        operation.wrapped_key = wrapping_cipher(new, salt).encrypt(root)
        operation.generation += 1
        operation.state = 'staged'
    elif phase == 'commit':
        if operation.state != 'staged' or wrapping_cipher(new, bytes(operation.salt)).decrypt(bytes(operation.wrapped_key)) != root:
            raise ValueError('Replacement does not unlock the staged root')
        rewrap(old, new)
        # Verify the committed vault and encrypted payload before transaction commit.
        record.refresh_from_db()
        if unlock(record, new)[0] != root:
            raise ValueError('Rewrap verification failed')
        operation.state = 'restart-required'
        operation.salt = operation.wrapped_key = None
    elif phase == 'confirm':
        if operation.state != 'restart-required' or not hmac.compare_digest(old, new):
            raise ValueError('Confirm using the replacement deployment input after restart')
        operation.state = 'confirmed'
    elif phase == 'cancel':
        if operation.state != 'staged':
            raise ValueError('Only an uncommitted stage can be cancelled')
        operation.state = 'cancelled'
        operation.salt = operation.wrapped_key = None
    else:
        raise ValueError('Unknown phase')
    operation.save()
    audit(None, 'main-secret.' + operation.state, operation.generation)


@transaction.atomic
def init_token(current, replacement, phase):
    secret_bytes(current)
    secret_bytes(replacement)
    ControlLock.objects.select_for_update().get(pk=1)
    operation, _ = SecretOperation.objects.get_or_create(kind='init', defaults={'state': 'none'})
    if phase == 'stage':
        if hmac.compare_digest(current, replacement) or operation.state == 'staged':
            raise ValueError('A new coordinated deployment rotation is required')
        operation.generation += 1
        operation.state = 'staged'
    elif phase == 'confirm':
        if operation.state != 'staged' or not hmac.compare_digest(current, replacement):
            raise ValueError('Restart with the coordinated replacement before confirmation')
        operation.state = 'confirmed'
    else:
        raise ValueError('Unknown phase')
    operation.save()
    audit(None, 'init-token.' + operation.state, operation.generation)
