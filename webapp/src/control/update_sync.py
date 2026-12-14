"""SPOT reconciliation. Network calls run only between short DB transactions."""
from datetime import timedelta
import time
from uuid import uuid4

from django.core.exceptions import PermissionDenied
from django.db import close_old_connections, transaction
from django.utils import timezone

from . import update_policy as policy
from . import update_wire as wire
from . import update_services as history
from .models import Daemon, DaemonUpdateState, UpdateGrant
from .services import audit, lock
from .update_wire import require, stamp


def owner(node):
    from .controller import identity
    return dict(v=1, daemon=str(node.pk), enrollment=str(node.enrollment_id), generation=node.generation,
                controller=identity(), boot=str(node.boot_id))


def current(node, binding):
    return Daemon.objects.get(pk=node.pk, enrollment_id=binding['enrollment'], generation=binding['generation'],
                              boot_id=binding['boot'], observed_boot_id=binding['boot'], revoked=False,
                              provisioned=True, error='')


@transaction.atomic
def enqueue(actor, daemon_id, action, revision, *, confirmed=False, outside_window=False, plan_digest=None):
    """Durable single-flight dispatch for the administration layer."""
    if not actor.is_active or not actor.is_superuser:
        raise PermissionDenied
    lock()
    node = Daemon.objects.get(pk=daemon_id, revoked=False, provisioned=True)
    row = DaemonUpdateState.objects.get(daemon=node, generation=node.generation, enrollment=node.enrollment_id)
    at = timezone.now()
    require(not row.command and not row.error and row.heartbeat and timedelta() <= at - row.heartbeat < timedelta(minutes=2))
    require(not node.update_jobs.filter(stage__in=['queued', 'sent'], finished=None, expires__gt=at).exists())
    require(row.summary['owner'] == owner(node) and not node.error and node.observed_boot_id == str(node.boot_id))
    data = row.summary['data']
    effective = policy.desired(node)
    require(action in ('check', 'install', 'restart-daemon') and type(outside_window) is bool
            and type(confirmed) is bool and type(revision) is int and revision == effective['revision'] == data['revision']
            and data['policy_hash'] == policy.fingerprint(effective) and not data['pending'] and not data['active']
            and row.cursor == data['cursor'] and data['ceiling'] != 'off')
    job = dict(id=str(uuid4()), revision=revision, action=action, confirmed=confirmed,
               outside_window=outside_window, expires=(at + timedelta(minutes=4)).isoformat())
    if action != 'check':
        require(confirmed and data['batches'] and data['lifecycle'] and not data['paused'] and not data['repair']
                and bool(data['debt']) == (action == 'restart-daemon')
                and effective['mode'] in ('security', 'stable') and effective['restart'] in ('required', 'always')
                and (data['ceiling'] == 'stable' or effective['mode'] == data['ceiling'])
                and (outside_window or stamp(data['start']) <= at < stamp(data['end'])))
    if action == 'install':
        require(plan_digest and plan_digest == data['plan'] and not data['stale'])
        require(timedelta() <= at - stamp(data['checked']) < timedelta(minutes=effective['interval_minutes']))
        job['plan_digest'] = plan_digest
    row.command = dict(owner=owner(node), payload=job, cursor=row.cursor)
    row.next_poll = at
    row.save()
    history.requested(node, actor, job, data)
    audit(actor, 'updates.' + action, f'{node.pk} {job["id"]} outside_window={outside_window}')
    return job['id']


def fresh_vpn(node, report):
    at = timezone.now()
    expected = {str(i.pk): i for i in node.instances.all()}
    if len(report['instances']) != len(expected):
        return False
    for item in report['instances']:
        instance = expected.pop(item['id'], None)
        if (not instance or item['accepted_revision'] != instance.revision
                or item['applied_revision'] != instance.revision or item['error']
                or item['observed_state'] != ('running' if instance.desired_state == 'running' else 'stopped')
                or not item['observed_at'] or abs((stamp(item['observed_at']) - at).total_seconds()) > 30):
            return False
    return not expected


@transaction.atomic
def reconcile(node, report, binding, data, cursor, page):
    lock()
    node = current(node, binding)
    row = DaemonUpdateState.objects.get(daemon=node, enrollment=node.enrollment_id, generation=node.generation)
    require(row.cursor == cursor and data['cursor'] >= cursor)
    if row.summary:
        old = row.summary['data']
        require(data['revision'] >= old['revision'] and data['cursor'] >= old['cursor'])
        if data['revision'] == old['revision']:
            require(data['policy_hash'] == old['policy_hash'])
        before, after = old['transaction'], data['transaction']
        if before and after and before['attempt'] == after['attempt']:
            require(before['job'] == after['job'])
            if before['phase'] not in wire.STAGES:
                require(before == after)
            elif after['phase'] in wire.STAGES:
                require(wire.STAGES.index(before['phase']) <= wire.STAGES.index(after['phase']))
        previous, restart = old['restart'], data['restart']
        if previous and restart and previous['request'] == restart['request']:
            require(previous['job'] == restart['job'] and previous['boot'] == restart['boot']
                    and (previous['phase'] == 'restarting' or previous == restart))
    rows = []
    backlog = row.events if row.events and not node.update_jobs.exists() else []
    if page:
        rows = wire.page(page, cursor, data['cursor'])
        row.events = (row.events + rows)[-64:]
        row.cursor = page['cursor']
        row.gap |= page['gap']
    row.inventory = data.get('inventory', {})
    row.summary = {'owner': binding, 'data': {k: v for k, v in data.items() if k != 'inventory'}}
    if data['debt'] or data['repair'] or (data['restart'] or {}).get('new_boot') != binding['boot']:
        row.confirmed = None
    row.heartbeat = at = timezone.now()
    previous_error = row.error
    row.error = ''
    row.next_poll = at + timedelta(seconds=5 if (row.command or data['active'] or data['pending']
                                                or data['debt'] or row.cursor < data['cursor']) else 60)
    effective = policy.desired(node)
    revision = effective['revision']
    supported = effective['mode'] == 'check' or data['batches'] and data['lifecycle']
    if row.command:
        job = row.command['payload']
        if (row.command['owner'] != binding or stamp(job['expires']) <= at or job['revision'] != revision
                or row.command['cursor'] != row.cursor or (data['pending'] or {}).get('id') == job['id']):
            row.command = None
    work = None
    if data['revision'] > revision or (data['revision'] == revision and data['policy_hash'] != policy.fingerprint(effective)):
        row.error = 'policy_conflict'
    elif not supported:
        row.error = 'unsupported_profile'
    elif row.cursor == data['cursor']:
        if revision != data['revision']:
            work = ('/v2/updates/policy', effective)
        else:
            policy.acknowledge(node.pk, node.generation, revision, data['policy_hash'], data['ceiling'], stamp(data['start']))
            restart, tx = data['restart'], data['transaction']
            if not data['debt'] and not data['repair'] and not data['active'] and not data['pending']:
                verified = (restart and restart['phase'] == 'locally-verified' and restart['new_boot'] == binding['boot']
                            and any(e.get('job') == restart['job'] and e.get('request') == restart['request']
                                    and e['result'] == 'locally-verified' for e in row.events))
                if verified and fresh_vpn(node, report):
                    row.confirmed = restart['job']
                    for grant in UpdateGrant.objects.filter(daemon=node, generation=node.generation, released=None,
                                                            job__in=[restart['job'], restart['request']]):
                        policy.release_grant(node.pk, grant.job, verified=True)
                if tx and tx['outcome'] in ('no-changes', 'blocked') and not tx['commit'] and any(
                        e['id'] == tx['job'] and e.get('outcome') == tx['outcome'] for e in row.events):
                    if UpdateGrant.objects.filter(daemon=node, job=tx['job'], released=None).exists():
                        policy.release_grant(node.pk, tx['job'], verified=True)
            pending = data['pending']
            if row.command and not pending and not data['active']:
                job = row.command['payload']
                work = ('/v2/updates/jobs/' + job['id'], job)
            elif (pending and pending['action'] != 'check' and effective['group'] and not data['active']
                  and not data['paused'] and not data['repair'] and stamp(pending['expires']) > at
                  and data['decision'] == 'grant_required' and data['grant'] != pending['id']):
                from django.core.exceptions import ValidationError
                try:
                    grant = policy.issue_grant(node.pk, node.generation, revision, pending['id'])
                except ValidationError:
                    row.error = 'grant_wait'
                else:
                    work = ('/v2/updates/jobs/' + pending['id'], {'action': 'grant', 'grant': grant})
    if work:
        row.next_poll = at + timedelta(seconds=5)
    if row.error and row.error != previous_error:
        history.notice(node, 'blocked', row.error)
    history.project(row, data, backlog + rows)
    row.save()
    return work


def sync(node, report, transport):
    binding = owner(node)
    require(report['boot_id'] == binding['boot'] and report['controller_id'] == binding['controller'])
    row = DaemonUpdateState.objects.get(daemon=node)
    deadline = time.monotonic() + 4

    def request(path, payload=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        body = None if payload is None else dict(owner=binding, cursor=data['cursor'], payload=payload)
        return wire.envelope(transport.request(path, body, timeout=min(1.5, remaining)), binding)

    data = wire.summary(request('/v2/updates'))
    page = request(f'/v2/updates/events?cursor={row.cursor}') if data['cursor'] > row.cursor else None
    work = reconcile(node, report, binding, data, row.cursor, page)
    if work:
        path, payload = work
        latest = current(node, binding)
        desired = policy.desired(latest)
        if path.endswith('/policy'):
            require(desired == payload)
        else:
            require(data['policy_hash'] == policy.fingerprint(desired))
        reply = request(path, payload)
        if path.endswith('/policy'):
            require(reply == {'revision': payload['revision'], 'hash': policy.fingerprint(payload)}
                    and type(reply['revision']) is int)
        else:
            require(reply == {'id': path.split('/')[-1], 'digest': policy.fingerprint(payload)})
            if payload['action'] != 'grant':
                with transaction.atomic():
                    lock()
                    DaemonUpdateState.objects.filter(daemon=node, command__payload__id=reply['id']).update(command=None)
                    node.update_jobs.filter(job=reply['id'], stage='queued').update(stage='sent')


def worker(daemon_id, report, address=None):
    """One bounded page and at most one mutation per pass, isolated from VPN delivery."""
    from .controller import Transport
    close_old_connections()
    row = None
    try:
        node = Daemon.objects.get(pk=daemon_id, provisioned=True, revoked=False, error='',
                                  boot_id=report['boot_id'], observed_boot_id=report['boot_id'])
        if not node.enrollment_id:
            return
        row, _ = DaemonUpdateState.objects.get_or_create(daemon=node, defaults={
            'enrollment': node.enrollment_id, 'generation': node.generation})
        require(row.enrollment == node.enrollment_id and row.generation == node.generation)
        if (row.next_poll and row.next_poll > timezone.now()
                and (not row.summary or row.summary['owner']['boot'] == report['boot_id'])):
            return
        sync(node, report, Transport(node, address=address))
    except Exception as exc:
        if row:
            legacy = isinstance(exc, NotImplementedError)
            if not row.error:
                history.notice(node, 'unavailable', 'Unsupported peer' if legacy else 'Synchronization failed')
            DaemonUpdateState.objects.filter(pk=row.pk).update(
                error='unsupported_peer' if legacy else 'update_sync_failed',
                next_poll=timezone.now() + timedelta(seconds=300 if legacy else 5))
    finally:
        close_old_connections()


def contact_lost(daemon_id):
    close_old_connections()
    try:
        DaemonUpdateState.objects.filter(daemon_id=daemon_id, daemon__revoked=False,
            heartbeat__lt=timezone.now() - timedelta(minutes=3)).update(error='contact_lost')
    finally:
        close_old_connections()
