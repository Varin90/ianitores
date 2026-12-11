"""Administrator commands stage immutable jobs; deployment remains a separate step."""
from datetime import timedelta
from uuid import UUID

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from . import credential_signing as signing
from .credential_inventory import record
from .models import (AuditEvent, CertificateAuthority, ControlLock, CredentialGeneration,
                     CredentialJob, CredentialParticipant, Daemon, DeviceCertificate, ManagedCredential)

OPEN_STATES = ('pending', 'staged', 'delivering', 'awaiting-confirmation', 'failed')
REASONS = ('unspecified', 'key_compromise', 'ca_compromise', 'affiliation_changed', 'superseded', 'cessation_of_operation')
ACTIONS = ('renew', 'rotate-key', 'revoke', 'retire', 'compromise', 'refresh-crl')
ERRORS = {'awaiting_activation': 'Awaiting verified credential delivery and trust acknowledgements.',
          'delivery_not_implemented': 'Awaiting verified credential delivery and trust acknowledgements.',
          'unreachable': 'Consumer could not be reached.', 'activation_failed': 'Replacement activation failed.',
          'trust_required': 'Consumer must install the replacement trust.', 'expired': 'Credential has expired.',
          'renewal_failed': 'Renewal staging failed; a bounded retry is scheduled.',
          'external_replacement_required': 'External renewal is due; supply a replacement through its certificate source.',
          'external_issuer_required': 'The external issuer must supply replacement trust before renewal.',
          'issuer_rollout_required': 'Issuer rollout must complete before renewing this certificate.',
          'renewal_cancelled': 'Automatic renewal was cancelled; explicit manual refresh or a new generation is required.',
          'activation_unconfirmed': 'Job completed without a confirmed new configured generation; operator review required.',
          'staged_expired': 'The staged replacement expired before activation; operator recovery is required.',
          'revoked': 'The credential has been revoked.'}
ERRORS.update({'rollout_deadline': 'Rollout deadline passed; explicit recovery/fencing is required.',
               'client_recovery_required': 'Compromised trust was replaced; issue a fresh device profile through explicit operator recovery.'})


def admin(actor):
    if not actor.is_active or not actor.is_superuser:
        raise PermissionDenied


def audit(actor, action, target):
    AuditEvent.objects.create(actor=actor, actor_name=actor.username if actor is not None else 'Credential lifecycle',
                              action='ca.' + action, target=str(target))


def issuance_allowed(authority):
    if authority.blocked_at:
        raise ValidationError('CA issuance is blocked by a committed retirement or compromise decision.')
    ca = authority.credentials.filter(purpose='ca').select_related('desired').first()
    if ca and ca.desired and ca.desired.revoked_at:
        raise ValidationError('The configured CA generation has been revoked.')


def identity_allowed(credential):
    """Refresh an existing authorized identity; do not resurrect retired owners."""
    authority = credential.authority
    if authority.instance_id and authority.instance.desired_state == 'deleted':
        raise ValidationError('Retired instances cannot receive new identities.')
    if authority.instance_id and authority.instance.daemon.revoked:
        raise ValidationError('The assigned daemon is revoked; recreate the instance on its replacement.')
    if credential.purpose == 'daemon' and not Daemon.objects.filter(pk=credential.owner_key, revoked=False).exists():
        raise ValidationError('Daemon identity is no longer authorized.')
    if credential.purpose == 'vpn-device':
        from .services import has_grant
        device = DeviceCertificate.objects.select_related('user', 'instance__daemon').get(pk=credential.owner_key)
        if device.revoked_at or not has_grant(device.user, device.instance):
            raise ValidationError('Device identity is no longer authorized.')


def consumers(credential):
    authority = credential.authority
    purpose = credential.purpose
    if purpose == 'vpn-device':
        return ['device:' + credential.owner_key]
    if purpose == 'daemon':
        return ['daemon:' + credential.owner_key]
    if authority.scope == 'instance':
        items = ['daemon:' + str(authority.instance.daemon_id)]
        if purpose == 'ca':
            items += ['device:' + str(v) for v in authority.instance.devices.filter(revoked_at=None).values_list('pk', flat=True)]
        return items
    if authority.scope == 'browser':
        items = ['webapp:https']
        if purpose == 'ca':
            items += ['operator-browser-trust'] + ['daemon:' + str(v) for v in Daemon.objects.filter(revoked=False).exclude(encrypted_identity=None).values_list('pk', flat=True)]
        return items
    return ['webapp:controller'] + ['daemon:' + str(v) for v in Daemon.objects.filter(revoked=False).exclude(encrypted_identity=None).values_list('pk', flat=True)]


def _job(actor, credential, base, action, key, *, target=None, reason='', emergency=False, parent=None):
    now = timezone.now()
    policy = credential.authority.policy
    job = CredentialJob.objects.create(credential=credential, base=base, target=target, action=action,
        idempotency_key=key, reason=reason, emergency=emergency, parent=parent,
        state='staged', due_at=now, deadline=now + timedelta(seconds=policy.rollout_seconds),
        overlap_until=now if emergency else now + timedelta(seconds=policy.rollout_seconds + policy.overlap_seconds),
        attempts=1, last_attempt_at=now, error_code='awaiting_activation')
    CredentialParticipant.objects.bulk_create([CredentialParticipant(job=job, consumer=consumer,
        state='awaiting-trust' if credential.purpose == 'ca' else 'awaiting-delivery') for consumer in consumers(credential)])
    audit(actor, 'action.' + action, job.pk)
    return job


def _stage(base, issuer=None, *, rotate=False):
    credential = base.credential
    policy = credential.authority.policy
    if credential.purpose == 'crl':
        pem = signing.crl(base, issuer, policy,
            CredentialGeneration.objects.filter(issuer=issuer, revoked_at__isnull=False))
        private = None
    else:
        pem, private = signing.certificate(base, issuer, policy, rotate=rotate)
    return record(credential.authority, credential.purpose, credential.owner_key, pem, private,
                  issuer=issuer, select_desired=False, state='staged')


def _stage_dependents(actor, root_job, ca):
    authority = root_job.credential.authority
    for credential in authority.credentials.exclude(purpose='ca').select_related('desired'):
        base = credential.desired
        if not base or base.revoked_at:
            continue
        try:
            identity_allowed(credential)
        except ValidationError:
            continue
        generation = _stage(base, ca)
        _job(actor, credential, base, 'renew', root_job.idempotency_key + ':' + str(credential.pk),
             target=generation, emergency=root_job.emergency, parent=root_job)


def _commit_revocation(actor, base, reason):
    credential = base.credential
    if base.revoked_at:
        raise ValidationError('Revocation is already committed and cannot be undone.')
    base.revoked_at, base.revocation_reason, base.state = timezone.now(), reason, 'revoked'
    base.save(update_fields=['revoked_at', 'revocation_reason', 'state'])
    if credential.purpose == 'vpn-device':
        from .services import revoke_device
        revoke_device(actor, credential.owner_key, reason=reason)
    elif credential.purpose == 'daemon':
        from .daemon_services import revoke
        revoke(actor, Daemon.objects.get(pk=credential.owner_key))
    elif credential.purpose == 'vpn-server':
        from .services import instance_action
        instance_action(actor, credential.authority.instance_id, 'stop')


@transaction.atomic
def request_action(actor, credential_id, action, *, request_id, expected_generation, expected_policy, reason=''):
    admin(actor)
    return _request_action(actor, credential_id, action, request_id=request_id,
        expected_generation=expected_generation, expected_policy=expected_policy, reason=reason)


@transaction.atomic
def automatic_action(credential, request_id):
    """Internal scheduler entry; HTTP callers can only use the admin wrapper."""
    return _request_action(None, credential.pk, 'renew', request_id=request_id,
        expected_generation=credential.desired_id, expected_policy=credential.authority.policy.revision)


def _request_action(actor, credential_id, action, *, request_id, expected_generation, expected_policy, reason=''):
    ControlLock.objects.select_for_update().get(pk=1)
    credential = ManagedCredential.objects.select_related('authority__policy', 'authority__instance', 'desired').get(pk=credential_id)
    if credential.authority.scope == 'browser':
        from .models import BrowserCertificateSource
        if BrowserCertificateSource.objects.filter(pk=1, mode__in=('upload', 'path')).exists():
            raise ValidationError('External HTTPS source selected. Supply replacements through HTTPS certificate source management.')
    key = str(UUID(str(request_id)))
    reason = reason or ('ca_compromise' if action == 'compromise' else
                        'cessation_of_operation' if action in ('revoke', 'retire') else '')
    existing = CredentialJob.objects.filter(idempotency_key=key).first()
    if existing:
        if (existing.credential_id, existing.action, existing.base_id, existing.reason) != (credential.pk, action, expected_generation, reason):
            raise ValidationError('Request identifier was already used for a different operation.')
        return existing
    if action not in ACTIONS or reason not in ('', *REASONS):
        raise ValidationError('Unsupported credential action or revocation reason.')
    if action in ('renew', 'rotate-key', 'refresh-crl') and reason:
        raise ValidationError('Revocation reasons apply only to security actions.')
    base = credential.desired
    if not base or base.pk != expected_generation or credential.authority.policy.revision != expected_policy:
        raise ValidationError('Credential or policy changed; reload the confirmation page.')
    if base.source != 'internal':
        raise ValidationError('Externally managed material must be replaced through its certificate source.')
    if action in ('retire', 'compromise', 'refresh-crl') and credential.purpose != 'ca':
        raise ValidationError('This action requires an authority.')
    if action == 'revoke' and credential.purpose in ('ca', 'crl'):
        raise ValidationError('Use CA retirement/compromise or CRL refresh as appropriate.')
    if action == 'rotate-key' and credential.purpose in ('vpn-device', 'crl'):
        raise ValidationError('Device key rotation requires an authenticated client CSR; CRLs have no key.')
    pending = credential.jobs.filter(state__in=OPEN_STATES)
    if credential.purpose == 'ca':
        pending = CredentialJob.objects.filter(credential__authority=credential.authority, state__in=OPEN_STATES)
    if pending.exists():
        if action in ('renew', 'rotate-key', 'refresh-crl'):
            raise ValidationError('An operation is already pending for this credential.')
        # A committed security decision supersedes any unactivated routine work.
        for job in pending:
            if job.action not in ('revoke', 'retire', 'compromise'):
                job.state = 'cancelled'
                job.error_code, job.next_attempt = '', None
                job.save(update_fields=['state', 'error_code', 'next_attempt', 'updated_at'])
                audit(actor, 'action.superseded', job.pk)
    if action == 'refresh-crl':
        issuance_allowed(credential.authority)
        identity_allowed(credential)
        from .credential_scheduler import renewal_due
        if timezone.now() >= renewal_due(base):
            raise ValidationError('Renew the CA before rebuilding its CRL.')
        crl_credential, _ = ManagedCredential.objects.get_or_create(authority=credential.authority, purpose='crl',
            owner_key=credential.authority.owner_key if not credential.authority.instance_id else str(credential.authority.instance_id))
        pem = signing.crl(crl_credential.desired, base, credential.authority.policy,
                          CredentialGeneration.objects.filter(issuer=base, revoked_at__isnull=False))
        generation = record(credential.authority, 'crl', crl_credential.owner_key, pem, issuer=base,
                            select_desired=False, state='staged')
        job = _job(actor, credential, base, action, key, target=base)
        _job(actor, crl_credential, crl_credential.desired, 'renew', key + ':crl', target=generation, parent=job)
        return job
    if action in ('renew', 'rotate-key'):
        issuance_allowed(credential.authority)
        identity_allowed(credential)
        credential.authority.policy.full_clean()
        if base.revoked_at:
            raise ValidationError('A revoked identity cannot be refreshed.')
        issuer = base.issuer
        if issuer and issuer.revoked_at:
            raise ValidationError('Issuer has been revoked; replace the CA first.')
        if issuer and issuer.source != 'internal':
            raise ValidationError('The external issuer must supply the replacement certificate.')
        if issuer:
            from .credential_scheduler import issuer_needed
            if issuer_needed(credential):
                raise ValidationError('Renew the issuer first rather than clipping the replacement lifetime.')
        target = _stage(base, issuer, rotate=action == 'rotate-key')
        job = _job(actor, credential, base, action, key, target=target)
        if credential.purpose == 'ca':
            _stage_dependents(actor, job, target)
        return job
    if action == 'revoke':
        _commit_revocation(actor, base, reason)
        return _job(actor, credential, base, action, key, target=base, reason=reason, emergency=True)
    if credential.authority.blocked_at:
        raise ValidationError('This authority already has a committed security decision.')
    credential.authority.blocked_at = timezone.now()
    credential.authority.blocked_reason = action
    credential.authority.save(update_fields=['blocked_at', 'blocked_reason'])
    base.revoked_at, base.revocation_reason, base.state = timezone.now(), reason, 'revoked'
    base.save(update_fields=['revoked_at', 'revocation_reason', 'state'])
    target = _stage(base, rotate=True) if action == 'compromise' else base
    job = _job(actor, credential, base, action, key, target=target, reason=reason, emergency=True)
    if action == 'compromise':
        _stage_dependents(actor, job, target)
    return job


def _cancel(actor, job, *, superseded=False):
    children = list(job.children.all())
    for item in [job, *children]:
        if (item.action in ('revoke', 'retire', 'compromise') or item.state not in ('pending', 'staged', 'failed', 'cancelled')
                or item.participants.filter(acknowledged_at__isnull=False).exists()
                or item.participants.exclude(state__in=('pending', 'awaiting-trust', 'awaiting-delivery')).exists()):
            raise ValidationError('Cannot cancel an activated operation or committed security decision.')
    for item in [job, *children]:
        item.state = 'cancelled'
        item.error_code, item.next_attempt = '', None
        item.save(update_fields=['state', 'error_code', 'next_attempt', 'updated_at'])
    audit(actor, 'action.superseded' if superseded else 'action.cancelled', job.pk)


@transaction.atomic
def control_job(actor, job_id, action, *, fingerprint=None, daemon_id=None, origin=None):
    admin(actor)
    ControlLock.objects.select_for_update().get(pk=1)
    job = CredentialJob.objects.select_related('credential__authority').get(pk=job_id)
    if job.parent_id:
        raise ValidationError('Manage dependent work through its parent lifecycle job.')
    if action == 'recover':
        from .credential_delivery import recover_rollout
        return recover_rollout(job.pk, actor)
    elif action == 'management-origin':
        from .models import CredentialRollout
        from urllib.parse import urlsplit
        from .credential_policy import canonical_name
        rollout, _ = CredentialRollout.objects.get_or_create(job=job)
        if job.credential.authority.scope != 'browser' or job.credential.purpose != 'ca' or rollout.phase != 'trust':
            raise ValidationError('Management-origin changes require a staged browser CA transition.')
        try:
            daemon = Daemon.objects.get(pk=daemon_id, revoked=False, provisioned=True)
        except (Daemon.DoesNotExist, ValidationError, ValueError, TypeError):
            raise ValidationError('Select an existing provisioned daemon.') from None
        try:
            parsed = urlsplit(origin)
            if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or
                    parsed.password is not None or parsed.path or parsed.query or parsed.fragment or parsed.port == 0):
                raise ValueError()
            canonical_name(parsed.hostname)
        except (ValueError, TypeError):
            raise ValidationError('Use a canonical HTTPS origin without a path or credentials.') from None
        leaf = next(i.target for i in job.children.all() if i.credential.purpose == 'browser')
        if parsed.hostname not in leaf.metadata['sans']:
            raise ValidationError('The replacement browser certificate must cover the requested origin.')
        rollout.management_origins[str(daemon.pk)] = parsed.geturl()
        rollout.save(update_fields=['management_origins'])
        audit(actor, 'management-origin.staged', job.pk)
    elif action == 'trust-installed':
        if (job.credential.authority.scope != 'browser' or (job.credential.purpose != 'ca' and job.action != 'import') or
                job.action in ('retire', 'refresh-crl') or not job.target or fingerprint != job.target.metadata['fingerprint_sha256']):
            raise ValidationError('Confirm the exact replacement browser CA fingerprint.')
        participant = job.participants.get(consumer='operator-browser-trust')
        participant.state, participant.confirmed, participant.acknowledged_at = 'installation-reported', job.target, timezone.now()
        participant.save()
        audit(actor, 'trust.installation-reported', job.pk)
    elif action == 'cancel':
        _cancel(actor, job)
    elif action == 'retry':
        if job.state not in ('staged', 'failed', 'awaiting-confirmation'):
            raise ValidationError('Only a pending or failed operation can be retried.')
        if job.action not in ('revoke', 'retire', 'compromise'):
            issuance_allowed(job.credential.authority)
            identity_allowed(job.credential)
            if job.base and job.base.revoked_at:
                raise ValidationError('The original identity was revoked; routine work cannot resume.')
            for item in [job, *job.children.select_related('credential')]:
                if item.state == 'cancelled':
                    continue
                if item.credential.desired_id != item.base_id:
                    raise ValidationError('Configured credentials changed; cancel stale work before staging again.')
                identity_allowed(item.credential)
                if item.base and item.base.revoked_at:
                    raise ValidationError('A dependent identity was revoked; cancel stale work before staging again.')
        job.next_attempt = timezone.now()
        job.save(update_fields=['next_attempt', 'updated_at'])
        audit(actor, 'action.retry', job.pk)
    else:
        raise ValidationError('Unsupported job action.')
    return job
