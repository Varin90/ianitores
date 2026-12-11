"""Bounded, durable staging checks; actual endpoint rollout belongs to delivery."""
from datetime import datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from django.core.exceptions import ValidationError
from django.db import transaction, close_old_connections
from django.utils import timezone

from .credential_inventory import signed_metadata
from .credential_lifecycle import (OPEN_STATES, automatic_action, identity_allowed, issuance_allowed, _cancel)
from .models import ControlLock, CredentialJob, CredentialRenewal, ManagedCredential

INTERVAL = 60
POLL_INTERVAL = 2
MAX_CHECKS = 32
BACKOFF_LIMIT = 3600


def _external_browser_source():
    from .models import BrowserCertificateSource
    return BrowserCertificateSource.objects.filter(pk=1, mode__in=('upload', 'path')).exists()


def backoff(attempts):
    return min(BACKOFF_LIMIT, INTERVAL * 2 ** min(max(attempts - 1, 0), 6))


def renewal_due(generation):
    # Read the signed object, not editable policy or a stale cached percentage.
    if generation.credential.purpose == 'browser' and generation.source != 'internal':
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        return min(datetime.fromisoformat(signed_metadata(cert.public_bytes(serialization.Encoding.PEM).decode())['renew_at'])
                   for cert in x509.load_pem_x509_certificates(generation.public_pem.encode()))
    metadata = signed_metadata(generation.public_pem, crl=generation.credential.purpose == 'crl')
    return datetime.fromisoformat(metadata['renew_at'])


def issuer_needed(credential, now=None):
    now = now or timezone.now()
    base = credential.desired
    if not base or base.issuer_id is None:
        return False
    issuer = base.issuer
    if now >= renewal_due(issuer):
        return True
    policy = credential.authority.policy
    days = {'vpn-device': policy.device_days, 'vpn-server': policy.server_days, 'crl': policy.crl_days}.get(
        credential.purpose, policy.deployment_days)
    end = datetime.fromisoformat(signed_metadata(issuer.public_pem)['valid_until'])
    return end < now + timedelta(days=days, seconds=policy.rollout_seconds + policy.overlap_seconds + 660)


def _pending(credential):
    return credential.jobs.filter(state__in=OPEN_STATES).select_related('target', 'base').order_by('-created_at').first()


def _remember(renewal, job, now):
    renewal.job = job
    renewal.state = 'awaiting-delivery'
    renewal.error_code = 'awaiting_activation'
    if job.state == 'failed':
        renewal.state, renewal.error_code = 'failed', job.error_code
        if job.next_attempt:
            renewal.next_check = max(renewal.next_check, job.next_attempt)
    if job.target:
        end = datetime.fromisoformat(job.target.metadata['valid_until'])
        if end <= now:
            renewal.state, renewal.error_code = 'blocked', 'staged_expired'
    renewal.attempts = max(renewal.attempts, 1)


def _stage(renewal, now):
    credential = renewal.credential
    # One event per signed base. Operator cancellation is retained until an
    # explicit manual request or a new configured generation supersedes it.
    key = uuid5(NAMESPACE_URL, 'ianitores:renew:' + str(credential.pk) + ':' + str(renewal.base_id))
    existing = CredentialJob.objects.filter(idempotency_key=str(key)).first()
    if existing:
        renewal.job = existing
        if existing.state == 'cancelled':
            renewal.state, renewal.error_code = 'cancelled', 'renewal_cancelled'
        elif existing.state == 'complete':
            renewal.state, renewal.error_code = 'blocked', 'activation_unconfirmed'
        else:
            _remember(renewal, existing, now)
        return
    # A CA due for renewal must not be held indefinitely behind an uninstalled
    # automatic leaf refresh. Never supersede manual work or acknowledged rollout.
    if credential.purpose == 'ca':
        for job in CredentialJob.objects.filter(credential__authority=credential.authority,
                state__in=OPEN_STATES, parent=None):
            if not CredentialRenewal.objects.filter(job=job).exists():
                raise ValidationError('Manual rollout requires operator resolution.')
            _cancel(None, job, superseded=True)
    renewal.last_attempt = now
    # The savepoint rolls back all new signed generations if staging fails.
    job = automatic_action(credential, key)
    renewal.attempts += 1
    _remember(renewal, job, now)


@transaction.atomic
def check_credential(credential_id):
    ControlLock.objects.select_for_update().get(pk=1)
    credential = ManagedCredential.objects.select_related('desired__issuer', 'authority__policy', 'authority__instance').get(pk=credential_id)
    renewal = CredentialRenewal.objects.get(credential=credential)
    now = timezone.now()
    renewal.credential = credential
    renewal.last_checked, renewal.next_check = now, now + timedelta(seconds=INTERVAL)
    try:
        if not credential.desired or credential.desired_id != renewal.base_id:
            raise ValidationError('Inventory generation changed.')
        renewal.due_at = renewal_due(credential.desired)
        issuance_allowed(credential.authority)
        identity_allowed(credential)
        if credential.desired.revoked_at:
            renewal.state, renewal.error_code = 'blocked', 'revoked'
        elif (pending := _pending(credential)) is not None:
            _remember(renewal, pending, now)
        elif now < renewal.due_at:
            renewal.state, renewal.error_code = 'scheduled', ''
        elif credential.desired.source != 'internal' or (credential.purpose == 'browser' and _external_browser_source()):
            renewal.state, renewal.error_code = 'external-due', 'external_replacement_required'
        elif credential.desired.issuer and credential.desired.issuer.source != 'internal':
            renewal.state, renewal.error_code = 'blocked', 'external_issuer_required'
        elif issuer_needed(credential, now):
            issuer_credential = credential.desired.issuer.credential
            issuer_renewal = CredentialRenewal.objects.get(credential=issuer_credential)
            issuer_renewal.credential = issuer_credential
            if issuer_credential.desired.source != 'internal':
                renewal.state, renewal.error_code = 'blocked', 'external_issuer_required'
            else:
                pending = _pending(issuer_credential)
                if pending is None:
                    # The issuer can be renewed early rather than repeatedly
                    # clipping leaf validity and reaching its next threshold.
                    with transaction.atomic():
                        _stage(issuer_renewal, now)
                    issuer_renewal.next_check = now + timedelta(seconds=INTERVAL)
                    issuer_renewal.save()
                    pending = issuer_renewal.job
                child = pending.children.filter(credential=credential, state__in=OPEN_STATES).first() if pending else None
                if child:
                    _remember(renewal, child, now)
                else:
                    renewal.state, renewal.error_code = 'blocked', 'issuer_rollout_required'
        else:
            with transaction.atomic():
                _stage(renewal, now)
    except Exception:
        # Exception text can include crypto/DB material. Store only this code.
        renewal.attempts += 1
        renewal.last_attempt = now
        renewal.state, renewal.error_code = 'blocked', 'renewal_failed'
        renewal.next_check = now + timedelta(seconds=backoff(renewal.attempts))
    renewal.save()
    return renewal


def run_due(*, limit=MAX_CHECKS):
    if not 1 <= limit <= MAX_CHECKS:
        raise ValueError('Invalid scheduler batch size')
    now = timezone.now()
    ids = list(CredentialRenewal.objects.filter(next_check__lte=now).order_by('next_check', 'pk')
               .values_list('credential_id', flat=True)[:limit])
    for credential_id in ids:
        check_credential(credential_id)
    return len(ids)


def worker():
    from .browser_source import poll
    try:
        close_old_connections()
        poll()
        run_due()
        from .credential_delivery import advance_local
        advance_local()
    finally:
        close_old_connections()


@transaction.atomic
def delivery_failed(job_id, error_code):
    """Shared retry bookkeeping for the segment 1.4 transport adapter."""
    if error_code not in ('unreachable', 'activation_failed', 'trust_required'):
        raise ValueError('Unsupported delivery failure code')
    ControlLock.objects.select_for_update().get(pk=1)
    job = CredentialJob.objects.get(pk=job_id)
    if job.state in ('complete', 'cancelled'):
        raise ValidationError('Terminal work cannot be retried.')
    now = timezone.now()
    job.attempts += 1
    job.last_attempt_at, job.state, job.error_code = now, 'failed', error_code
    job.next_attempt = now + timedelta(seconds=backoff(job.attempts))
    job.save()
    return job
