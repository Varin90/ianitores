"""Local SPOT projections. Writers run under the controller reservation lock."""
from datetime import timedelta
from uuid import UUID

from django.utils import timezone

from . import update_wire as wire
from .models import AuditEvent, UpdateEvent, UpdateJob, UpdatePackageChange


def notice(node, action, detail):
    AuditEvent.objects.create(actor_name='Update controller', action='updates.' + action,
                              target=f'{node.pk} {detail}'[:160])


def requested(node, actor, job, data):
    UpdateJob.objects.create(daemon=node, job=job['id'], source='manual', actor=actor.username,
        action=job['action'], revision=job['revision'], digest=job.get('plan_digest', ''),
        window='' if job['outside_window'] else data['slot'], expires=wire.stamp(job['expires']), stage='queued')


def record_event(row, event):
    node = row.daemon
    ident = event.get('request') or event['id']
    job, _ = UpdateJob.objects.get_or_create(daemon=node, job=ident, defaults={
        'source': 'daemon', 'action': event['action'], 'revision': event.get('revision'),
        'window': event.get('slot') or ''})
    _, created = UpdateEvent.objects.get_or_create(daemon=node, sequence=event['sequence'],
                                                   defaults={'job': job, 'detail': event})
    if not created:
        return
    if job.action == 'maintenance':
        job.action = event['action']
    if job.revision is None and 'revision' in event:
        job.revision = event['revision']
    if not job.window and event.get('slot'):
        job.window = event['slot']
    job.started = job.started or wire.stamp(event['started_at'])
    job.stage = event['result']
    job.finished = None if job.stage in ('restarting', 'retry') else wire.stamp(event['finished_at'])
    job.digest = event.get('plan_digest') or job.digest
    attempt = event.get('attempt')
    if type(attempt) is int:
        job.attempts = max(job.attempts, attempt)
    elif attempt and str(job.attempt) != attempt:
        job.attempts += int(bool(job.attempt) or not job.attempts)
        job.attempt = attempt
    elif not job.attempts:
        job.attempts = 1
    job.save()
    if event['action'] in ('check', 'refresh'):
        row.last_check_result = event['result']
    notice(node, 'result', f"{ident} {event['action']} {event['result']}")
    changes = {}
    for side in ('before', 'after'):
        items = event.get(side)
        if isinstance(items, list):
            for item in items:
                key = item.get('name', 'bsdutils'), item['architecture']
                changes.setdefault(key, {})[side] = item['version']
    if changes:
        job.changes.all().delete()
        UpdatePackageChange.objects.bulk_create([
            UpdatePackageChange(job=job, name=name, architecture=arch, **values)
            for (name, arch), values in changes.items() if values.get('before') != values.get('after')])


def project(row, data, events):
    node = row.daemon
    jobs = node.update_jobs
    for event in events:
        record_event(row, event)
    if data['installed_at']:
        installed = wire.stamp(data['installed_at'])
        if not row.last_install or installed > row.last_install:
            row.last_install = installed
    pending = data['pending']
    if pending:
        job, _ = jobs.get_or_create(job=pending['id'], defaults=dict(source='daemon', action=pending['action'],
            revision=data['revision'], window=data['slot'], expires=wire.stamp(pending['expires']), stage='pending'))
        if job.stage in ('queued', 'sent'):
            job.stage = 'pending'
            job.save(update_fields=['stage'])
    tx = data['transaction']
    if data['active'] and (not tx or tx['job'] != data['active']) and not (
            data['restart'] and data['restart']['phase'] == 'restarting'):
        jobs.get_or_create(job=data['active'], defaults=dict(source='daemon', action='maintenance',
                           revision=data['revision'], stage='active', started=row.heartbeat))
    if tx:
        job, _ = jobs.get_or_create(job=tx['job'], defaults=dict(source='daemon', action='install', stage=tx['phase']))
        if str(job.attempt) != tx['attempt']:
            job.attempts += int(bool(job.attempt) or not job.attempts)
            job.attempt = tx['attempt']
        if not job.finished:
            job.stage = tx['phase']
        job.save()
    restart = data['restart']
    if restart:
        for job in jobs.filter(job__in=[restart['job'], restart['request']]):
            if job.evidence != restart:
                job.evidence = restart
                job.save(update_fields=['evidence'])
            if row.confirmed and str(row.confirmed) == restart['job'] and not job.confirmed_at:
                job.confirmed_at = row.heartbeat
                job.save(update_fields=['confirmed_at'])
                notice(node, 'confirmed', job.job)
    protected = [value for value in (data['active'], data['debt'], (pending or {}).get('id'),
                 (tx or {}).get('job'), (restart or {}).get('request'), (restart or {}).get('job')) if value]
    expired = jobs.filter(finished=None, expires__lte=row.heartbeat).exclude(job__in=protected)
    if expired.update(stage='expired-unconfirmed', finished=row.heartbeat):
        notice(node, 'expired', 'Job expired without confirmation')
    # Materialize IDs first: MySQL disallows LIMIT in an IN subquery.
    obsolete = list(jobs.exclude(job__in=protected).order_by('-pk').values_list('pk', flat=True)[256:320])
    if obsolete:
        jobs.filter(pk__in=obsolete).delete()
    UpdateEvent.objects.filter(daemon=node, sequence__lte=max(0, row.cursor - 512)).delete()


def describe(node):
    now = timezone.now()
    row = getattr(node, 'spot', None)
    data = row.summary.get('data', {}) if row else {}
    policy = node.desired_update
    alerts = []
    labels = []
    if node.revoked:
        return dict(label='Revoked', alerts=[])
    if row and row.error in ('unsupported_peer', 'unsupported_profile'):
        alerts.append('Unsupported daemon or deployment profile')
    elif row and row.error:
        alerts.append('Update synchronization: ' + row.error.replace('_', ' '))
    if node.policy_pending and node.provisioned:
        alerts.append('Policy pending')
    if not data:
        return dict(label=' · '.join(alerts) or 'Never checked', alerts=alerts)
    restart = data['restart'] or {}
    tx = data['transaction'] or {}
    stale = (not row.heartbeat or abs(now - row.heartbeat) >= timedelta(minutes=2)
             or row.summary['owner']['boot'] != str(node.boot_id) or node.error or row.error
             or row.generation != node.generation or row.enrollment != node.enrollment_id)
    checked = wire.stamp(data['checked']) if data['checked'] else None
    fresh = (not stale and not node.policy_pending and not data['stale'] and checked and
             timedelta() <= now - checked < timedelta(minutes=policy['interval_minutes']))
    if data['repair']:
        alerts.append('Repair required · installation locked')
    if data['debt']:
        overdue = row.last_install and now - row.last_install > timedelta(minutes=15)
        alerts.append('Restart overdue' if overdue else 'Restart outstanding')
    if restart.get('phase') == 'restarting' and now - wire.stamp(restart['updated_at']) > timedelta(minutes=3):
        alerts.append('Recovery deadline missed')
    if restart.get('phase') == 'locally-verified' and not row.confirmed and now - wire.stamp(restart['updated_at']) > timedelta(minutes=3):
        alerts.append('Controller confirmation overdue')
    if restart.get('phase') in ('preflight-failed', 'restart-exceptions', 'restart-verification-failed'):
        alerts.append('Restart failed')
    if tx.get('phase') in ('failed', 'verification-failed', 'interrupted', 'overrun', 'blocked'):
        alerts.append('Installation: ' + tx['phase'])
    if policy['mode'] == 'stable' and data['ceiling'] == 'security':
        alerts.append('Stable updates exceed the local limit')
    if data['ceiling'] == 'off':
        labels.append('Disabled')
    elif not fresh:
        alerts.append('Stale inventory' if checked else 'Never checked')
    else:
        security = data['coverage'].get('security', 0)
        if security:
            alerts.append(f'{security} security updates')
        if data['blocked']:
            alerts.append(f"{data['blocked']} blocked")
    if row.last_check_result and row.last_check_result not in ('checked', 'installed_only'):
        alerts.append('Check failed: ' + row.last_check_result)
    if stale:
        alerts.append('Observations stale')
    if data['paused']:
        labels.append('Paused')
    if data['active']:
        labels.append('Installing' if tx.get('job') == data['active'] else 'Maintenance active')
    elif row.command or data['pending'] or getattr(node, 'waiting_update', False):
        labels.append('Pending maintenance')
    elif data['ceiling'] != 'off' and not data['paused'] and not node.policy_pending:
        labels.append('Check only' if policy['mode'] == 'check' or data['ceiling'] == 'check' else 'Scheduled')
    if restart and not data['debt'] and not stale and restart.get('new_boot') == str(node.boot_id):
        labels.append('Controller-confirmed' if row.confirmed == UUID(restart['job'])
                      else restart['phase'].replace('-', ' ').capitalize())
    return dict(label=' · '.join(alerts + labels), alerts=alerts, fresh=bool(fresh), checked=checked,
                 ready=not stale and not node.policy_pending and not row.command and not data['pending']
                       and not getattr(node, 'waiting_update', False)
                       and not data['active'] and data['ceiling'] != 'off' and row.cursor == data['cursor'])
