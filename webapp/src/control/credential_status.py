"""Public-only projections: validity, DB intent and confirmed delivery stay distinct."""
from .credential_inventory import lifetime_status
from .credential_lifecycle import ERRORS, OPEN_STATES, consumers
from .models import Daemon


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
    return {'id': generation.pk, 'number': generation.number, 'metadata': generation.metadata,
            'lifetime': lifetime_status(generation.metadata), 'source': generation.source,
            'state': generation.state, 'revoked_at': generation.revoked_at,
            'revocation_reason': generation.revocation_reason, 'issuer_id': generation.issuer_id}


def job_summary(job):
    participants = []
    allowed_states = ('pending', 'awaiting-trust', 'awaiting-delivery', 'awaiting-installation',
                      'installation-reported', 'confirmed', 'failed', 'unreachable')
    for participant in job.participants.select_related('confirmed'):
        participants.append({'consumer': participant.consumer,
            'state': participant.state if participant.state in allowed_states else 'unknown',
            'generation': participant.confirmed.number if participant.confirmed else None,
            'acknowledged_at': participant.acknowledged_at, 'last_attempt': participant.last_attempt,
            'error': ERRORS.get(participant.error_code, 'Operation failed.' if participant.error_code else '')})
    return {'id': job.pk, 'parent_id': job.parent_id, 'action': job.action, 'state': job.state,
            'can_ack_trust': job.credential.authority.scope == 'browser' and (job.credential.purpose == 'ca' or job.action == 'import') and job.action not in ('retire', 'refresh-crl') and job.state in OPEN_STATES,
            'fingerprint': job.target.metadata['fingerprint_sha256'] if job.target else '',
            'rollout_phase': job.rollout.phase if hasattr(job, 'rollout') else 'not started',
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


def credential_summary(credential):
    current = generation_summary(credential.desired)
    active = generation_summary(credential.active)
    jobs = list(credential.jobs.select_related('base', 'target').order_by('-created_at'))
    status = 'unknown'
    if current:
        life = current['lifetime']
        status = ('revoked' if current['revoked_at'] else 'expired' if life['expired'] else
                  'not yet valid' if life['not_yet_valid'] else 'due' if life['due'] else 'healthy')
    pending = [job for job in jobs if job.state in OPEN_STATES]
    if status not in ('revoked', 'expired') and pending:
        status = 'failed' if any(j.state == 'failed' for j in pending) else 'staged'
        if any(j.participants.filter(state='unreachable').exists() for j in pending):
            status = 'unreachable'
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
    renewal = getattr(credential, 'renewal', None)
    return {'id': credential.pk, 'purpose': credential.purpose, 'owner': credential.owner_key,
            'status': status, 'current': current, 'active': active, 'consumers': known_consumers,
            'observed_at': credential.observed_at,
            'external': bool(current and current['source'] != 'internal'), 'jobs': [job_summary(j) for j in jobs],
            'next_action': min(next_actions) if next_actions else None,
            'last_attempt': max((j.last_attempt_at for j in jobs if j.last_attempt_at), default=None),
            'last_success': max((j.completed_at for j in jobs if j.completed_at), default=None),
            'awaiting': 'awaiting delivery/trust' if pending else 'unknown' if not active else 'confirmed',
            'actions': actions_for(credential),
            'renewal': {'state': renewal.state, 'due_at': renewal.due_at, 'next_check': renewal.next_check,
                        'last_checked': renewal.last_checked, 'attempts': renewal.attempts,
                        'error': ERRORS.get(renewal.error_code, 'Operation failed.' if renewal.error_code else '')} if renewal else None,
            'history': [generation_summary(g) for g in credential.generations.order_by('-number')]}
