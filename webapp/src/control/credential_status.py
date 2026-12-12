"""Public-only projections: validity, DB intent and confirmed delivery stay distinct."""
from datetime import datetime

from django.utils import timezone

from .credential_inventory import lifetime_status
from .credential_lifecycle import ERRORS, OPEN_STATES, consumers
from .models import CredentialParticipant, Daemon


def actions_for(credential):
    if credential.purpose == 'browser':
        from .models import BrowserCertificateSource
        if BrowserCertificateSource.objects.filter(pk=1, mode__in=('upload', 'path')).exists():
            return []
    if not credential.desired or credential.desired.revoked_at or credential.authority.blocked_at:
        return []
    purpose = credential.purpose
    actions = [('renew', 'Refresh CA' if purpose == 'ca' else 'Refresh CRL' if purpose == 'crl' else 'Refresh certificate')]
    if purpose not in ('crl', 'vpn-device'):
        actions.append(('rotate-key', 'Rotate key / replace CA' if purpose == 'ca' else 'Rotate key'))
    if purpose == 'ca':
        actions += [('refresh-crl', 'Refresh CRL'), ('retire', 'Retire CA'), ('compromise', 'Declare CA compromised')]
    elif purpose != 'crl':
        actions.append(('revoke', 'Revoke certificate'))
    return actions


def generation_summary(generation):
    if not generation:
        return None
    metadata = generation.metadata
    life = None
    if metadata.get('valid_from') and metadata.get('valid_until') and metadata.get('renew_at'):
        life = lifetime_status(metadata)
    if generation.revoked_at or generation.state == 'revoked':
        label, style = 'Revoked', 'status-error'
    elif not life:
        label, style = 'Validity unknown', 'status-unknown'
    elif life['expired']:
        label, style = 'Expired', 'status-error'
    elif life['not_yet_valid']:
        label, style = 'Not yet valid', 'pending'
    elif generation.state == 'retired':
        label, style = 'Retired', 'status-off'
    elif life['due']:
        label, style = 'Renewal due', 'pending'
    else:
        label, style = 'Within lifetime', 'status-ok'
    return {'id': generation.pk, 'number': generation.number, 'metadata': generation.metadata,
            'lifetime': life, 'source': generation.source, 'label': label, 'style': style,
            'expires': datetime.fromisoformat(metadata['valid_until']) if metadata.get('valid_until') else None,
            'state': generation.state, 'revoked_at': generation.revoked_at,
            'revocation_reason': generation.revocation_reason, 'issuer_id': generation.issuer_id}


def job_summary(job):
    participants = []
    owner = job.parent or job
    phase = owner.rollout.phase if hasattr(owner, 'rollout') else ''
    # Device installation is acknowledged against the replacement leaf, not the CA.
    devices = {}
    if job.credential.purpose == 'ca' and job.credential.authority.scope == 'instance':
        devices = {p.consumer: p for p in CredentialParticipant.objects.filter(
            job__parent=job, job__credential__purpose='vpn-device', consumer__startswith='device:'
        ).select_related('job', 'confirmed')}
    outstanding = 0
    allowed_states = ('pending', 'awaiting-trust', 'awaiting-delivery', 'awaiting-installation',
                      'installation-reported', 'confirmed', 'failed', 'unreachable')
    for participant in job.participants.select_related('confirmed'):
        if participant.consumer.startswith('device:') and job.credential.purpose == 'ca':
            participant = devices.get(participant.consumer)
            if not participant:
                continue
        deferred = participant.consumer == 'webapp:https' and phase == 'trust' and not owner.emergency
        # A trust-phase acknowledgement is not proof of the switch or retirement.
        reported = (participant.state == 'installation-reported' and participant.acknowledged_at
                    and participant.confirmed_id and participant.confirmed_id == participant.job.target_id)
        verified = (participant.state == 'confirmed' and participant.acknowledged_at and
                    (phase in ('', 'complete') or participant.phase == phase))
        if not (reported or verified or deferred):
            outstanding += 1
        participants.append({'consumer': participant.consumer,
            'phase': participant.phase, 'verified': bool(verified), 'reported': bool(reported), 'deferred': deferred,
            'state': participant.state if participant.state in allowed_states else 'unknown',
            'generation': participant.confirmed.number if participant.confirmed else None,
            'acknowledged_at': participant.acknowledged_at, 'last_attempt': participant.last_attempt,
            'error': ERRORS.get(participant.error_code, 'Operation failed.' if participant.error_code else '')})
    return {'id': job.pk, 'parent_id': job.parent_id, 'action': job.action, 'state': job.state,
            'can_ack_trust': job.credential.authority.scope == 'browser' and (job.credential.purpose == 'ca' or job.action == 'import') and job.action not in ('retire', 'refresh-crl') and job.state in OPEN_STATES,
            'fingerprint': job.target.metadata['fingerprint_sha256'] if job.target else '',
            'rollout_phase': phase or 'not started', 'outstanding': outstanding,
            'open': job.state in OPEN_STATES,
            'overdue': job.state in OPEN_STATES and job.deadline and job.deadline <= timezone.now(),
            'origin_changes': job.rollout.management_origins if hasattr(job, 'rollout') else {},
            'reason': job.reason, 'emergency': job.emergency,
            'base': job.base.number if job.base else None, 'target': job.target.number if job.target else None,
            'due_at': job.due_at, 'next_attempt': job.next_attempt, 'last_attempt': job.last_attempt_at,
            'last_success': job.completed_at, 'deadline': job.deadline, 'overlap_until': job.overlap_until,
            'error': ERRORS.get(job.error_code, 'Operation failed.' if job.error_code else ''),
            'participants': participants, 'can_retry': job.parent_id is None and job.state in ('staged', 'failed', 'awaiting-confirmation'),
            'can_cancel': job.parent_id is None and job.action not in ('revoke', 'retire', 'compromise')
                and job.state in ('pending', 'staged', 'failed'),
            'can_recover': job.parent_id is None and job.action not in ('revoke', 'retire') and job.state == 'failed'}


def credential_summary(credential, *, compact=False):
    current = generation_summary(credential.desired)
    active = generation_summary(credential.active)
    jobs = credential.open_jobs if compact else list(credential.jobs.select_related(
        'base', 'target', 'rollout', 'parent__rollout').order_by('-created_at'))
    status = 'unknown'
    if current:
        life = current['lifetime']
        status = ('revoked' if current['revoked_at'] else 'unknown' if not life else 'expired' if life['expired'] else
                  'not yet valid' if life['not_yet_valid'] else 'due' if life['due'] else 'healthy')
    pending = [job for job in jobs if job.state in OPEN_STATES]
    if status not in ('revoked', 'expired') and pending:
        status = next(state for state in ('failed', 'awaiting-confirmation', 'delivering', 'staged', 'pending')
                      if any(j.state == state for j in pending))
        if not compact and any(j.participants.filter(state='unreachable').exists() for j in pending):
            status = 'unreachable'
    renewal = getattr(credential, 'renewal', None)
    verified = bool(active and credential.active_id == credential.desired_id and credential.observed_at)
    summary = {'id': credential.pk, 'purpose': credential.purpose, 'owner': credential.owner_key,
               'status': status, 'current': current, 'active': active, 'observed_at': credential.observed_at,
               'external': bool(current and current['source'] != 'internal'),
               'awaiting': 'awaiting delivery/trust' if pending else 'confirmed' if verified else 'unknown',
               'verified': verified, 'pending': len(pending),
               'renewal': {'state': renewal.state, 'due_at': renewal.due_at, 'next_check': renewal.next_check,
                           'last_checked': renewal.last_checked, 'attempts': renewal.attempts,
                           'error': ERRORS.get(renewal.error_code, 'Operation failed.' if renewal.error_code else '')} if renewal else None}
    if compact:
        return summary
    known_consumers = []
    for consumer in consumers(credential):
        item = {'name': consumer, 'last_contact': None, 'connectivity': 'unknown'}
        if consumer.startswith('daemon:'):
            daemon = Daemon.objects.filter(pk=consumer.split(':', 1)[1]).first()
            if daemon:
                item.update(name=daemon.name + ' (' + consumer + ')', last_contact=daemon.last_contact,
                            connectivity='revoked' if daemon.revoked else 'unreachable' if daemon.error else 'last contact recorded' if daemon.last_contact else 'unknown')
        known_consumers.append(item)
    next_actions = [j.next_attempt or j.due_at for j in pending]
    return {**summary, 'consumers': known_consumers, 'jobs': [job_summary(j) for j in jobs],
            'next_action': min(next_actions) if next_actions else None,
            'last_attempt': max((j.last_attempt_at for j in jobs if j.last_attempt_at), default=None),
            'last_success': max((j.completed_at for j in jobs if j.completed_at), default=None),
            'actions': actions_for(credential),
            'history': [generation_summary(g) for g in credential.generations.order_by('-number')]}
