"""Daemon-side durable install protocol. No package writes in this process."""
import os
import socket
import time
from uuid import uuid4

from . import maintenance, transactions
from .api import strict_json
from .package_channel import receive, refresh
from .state import canonical
from .update_policy import digest, fresh, now, utc
from .update_store import MAX_MANIFEST


def available():
    return transactions.ENABLE.is_file() and 'IANITORES_TRANSACTION_FD' in os.environ


def evidence(record=None):
    from .updates import run
    records = []
    for line in run('installed').decode().splitlines():
        flags, name, arch, version = line.split('\t')
        if record and 'batch' in record:
            if any((name, arch) == (p['name'], p['architecture']) for p in record['batch']):
                records.append({'name': name, 'version': version, 'architecture': arch, 'flags': flags})
        elif record and 'batch' not in record and name == 'bsdutils':  # v3 pilot recovery
            records.append({'version': version, 'architecture': arch, 'flags': flags})
    return records


def acknowledge(engine, attempt):
    """Local operator sign-off after supervised repair, never an installer."""
    from .updates import package_locks, installed, finish
    with engine.store.locked() as state, package_locks():
        record = state['transaction']
        manifest = state['manifest']
        if (not state['repair_required'] or not record or record['attempt'] != attempt
                or state['active_job'] or state['stale'] or not manifest
                or not fresh(manifest['checked_at'], now(), state['policy'])
                or utc(manifest['checked_at']) <= utc(record['transitions'][-1][1])):
            raise ValueError('Fresh post-repair scan and matching attempt required')
        transactions.audit()
        local = installed()
        after = evidence(record)
        if local['packages'] != state['installed']['packages']:
            raise ValueError('Inventory changed')
        if 'batch' in record:
            allowed = {(p['name'], p['architecture']): (p['installed'], p['candidate']) for p in record['batch']}
            for p in after:
                if p['flags'] != 'ii ' or p['version'] not in allowed.pop((p['name'], p['architecture'])):
                    raise ValueError('Unexpected repaired version')
            if any(old for old, new in allowed.values()):
                raise ValueError('Missing package')
        elif (len(after) != 1
                or after[0]['flags'] != 'ii ' or after[0]['architecture'] != 'amd64'
                or (after != record['before'] and after[0]['version'] != record['target']
                    and not (record['before'] and after[0]['version'] == record['before'][0]['version']))):
            raise ValueError('Operator review required')
        state['active_job'] = {'id': str(uuid4()), 'action': 'acknowledge-repair',
                               'attempt': attempt, 'started_at': now()}
        state['repair_required'] = False
        state['schedule'].update(last_decision='repair-reviewed', pending=None, slot_retry=None)
        finish(state, 'repair-reviewed')
        engine.store.commit(state)


def debt(state, job):
    state['restart_debt'] = {'action': 'restart-daemon', 'job': job['id']}


def recover(store, state):
    """Run before a startup scan can replace the interrupted-job evidence."""
    from .updates import package_locks, finish, installed, ScanError
    active = state['active_job']
    interrupted = active and active['action'] == 'install'
    if not interrupted and not available():
        return
    record = state['transaction']
    uncertain = interrupted and record['commit']
    try:
        with package_locks():
            if interrupted:
                record['after'] = evidence(record)
                if record['before'] is not None and record['before'] != record['after']:
                    uncertain = True
            transactions.audit()
            local = installed()
            if interrupted:
                state['installed'] = local
    except ScanError as error:
        if error.args[0] == 'package_busy' and not interrupted:
            from .update_store import Busy
            raise Busy from None
        state['repair_required'] = True
    except (transactions.Refused, OSError, ValueError):
        state['repair_required'] = True
    if uncertain:
        state['repair_required'] = True
        debt(state, active)
    if interrupted:
        result = 'repair-required' if state['repair_required'] else 'interrupted'
        record['phase'] = result
        record['transitions'].append([result, now()])
        state['stale'] = True
        state['schedule'].update(pending=None, slot_retry=None, last_decision=result)
        if record.get('slot'):
            state['last_slot'] = record['slot']
        finish(state, result)
    elif state['repair_required'] and not record:
        # An abnormal dpkg state can predate our first install.
        state['stale'] = True
        state['transaction'] = {'attempt': str(uuid4()), 'phase': 'repair-required', 'commit': False,
                                'before': [], 'batch': [], 'after': None,
                                'transitions': [['repair-required', now()]]}
    if interrupted or state['repair_required']:
        store.commit(state)


def admission(engine, state, supervisor, grant, job, start, end, size):
    if (supervisor.revoked or supervisor.closing or getattr(supervisor, 'maintenance_stop', False)
            or supervisor.generation != engine.store.generation
            or os.path.lexists(engine.store.root / 'revoked.json')):
        return 'cancelled'
    at = utc(now())
    credentials = supervisor.credentials
    deadlines = ((credentials.state or {}).get('trust_deadline'),
                 credentials.owner.get('token_rotation', {}).get('deadline'))
    conflict = (supervisor.lock.locked() or credentials.lock.locked()
                or any(d and utc(d) > at for d in deadlines))
    disk = os.statvfs('/')
    if not job['outside_window'] and (end - at).total_seconds() < 120:
        return 'insufficient_window'
    return maintenance.blocked(
        state, job, engine.node, at, engine.local, start, end,
        suspect=engine.clock.suspect(at, state['schedule']['clock_floor']), conflict=conflict,
        grant=grant, generation=engine.store.generation, required_bytes=size,
        free_bytes=disk.f_bavail * disk.f_frsize, free_inodes=disk.f_favail)


def exchange(engine, state, job, stage, admit):
    record = state['transaction']
    pid = int(os.environ['IANITORES_TRANSACTION_PID'])
    request = {'v': 1, 'action': 'install', 'owner': engine.store.binding,
               'mode': state['policy']['mode'], 'digest': record['digest'],
               'revision': job['revision'], 'sequence': state['sequence'] + 1,
               'job': record['attempt'], 'expires': time.monotonic_ns() + 30_000_000_000}
    phases = iter(('downloading', 'ready', 'auditing'))
    with socket.socket(fileno=os.dup(int(os.environ['IANITORES_TRANSACTION_FD']))) as sock:
        sock.settimeout(300)
        sock.send(canonical(request))
        denied = None
        while True:
            reply = strict_json(receive(sock, pid, 512))
            if reply['job'] != request['job']:
                raise ValueError('Wrong transaction')
            if 'result' in reply:
                result = reply['result']
                if result not in ('transient', 'package_busy', 'failed', 'repair-required',
                                  'integrity_failed', 'unsupported_payload', 'space_required',
                                  'cancelled', 'plan_changed', 'changed'):
                    raise ValueError('Unknown result')
                if result == 'changed' and record['phase'] != 'auditing':
                    raise ValueError('Missing audit')
                return denied or result
            phase = reply['phase']
            if not phase or phase != next(phases, None):
                raise ValueError('Unexpected transition')
            stage(phase)
            if phase == 'ready':
                denied = admit()
                if denied:
                    sock.send(b'{}')
                    continue
                record['commit'] = True
                stage('installing')
                denied = admit()
                if denied:
                    record['commit'] = False
                    sock.send(b'{}')
                    continue
                # Wait for the worker. Never time out or signal dpkg.
                sock.settimeout(None)
            sock.send(canonical({'job': request['job'], 'phase': phase, 'digest': record['digest']}))


def execute(engine, state, supervisor, grant, job, start, end):
    from .updates import ScanError, finish, installed, package_locks
    store = engine.store
    plan = transactions.preview(state)
    batch = plan['batch']
    record = state['transaction'] = {
        'job': job['id'], 'attempt': str(uuid4()), 'slot': job.get('slot'),
        'digest': plan['digest'], 'commit': False, 'before': None, 'after': None,
        'batch': batch, 'blocked': plan['blocked'],
        'transitions': [], 'phase': 'queued'}
    state['active_job'] = {'id': job['id'], 'action': 'install', 'started_at': now()}

    def stage(phase):
        record['phase'] = phase
        record['transitions'].append([phase, now()])
        store.commit(state)

    def admit():
        with engine.admission_lock:
            engine.preparing = None
            if engine.cancelled:
                return 'cancelled'
            supervisor.package_commit = True
            return admission(engine, state, supervisor, grant, job, start, end,
                             plan['bytes'] + 3 * plan['unpacked'])

    stage('queued')
    try:
        stage('checking')
        with package_locks():
            transactions.audit()
            record['before'] = evidence(record)
            if installed()['packages'] != state['installed']['packages']:
                raise transactions.Refused('plan_changed')
        if 'slot' not in job and job.get('plan_digest') != plan['digest']:
            raise transactions.Refused('plan_changed')
        stage('planned')
        if not batch:
            result = 'blocked' if plan['blocked'] else 'no-changes'
        else:
            result = exchange(engine, state, job, stage, admit)
    except transactions.Refused as exc:
        result = exc.args[0]
    except ScanError as exc:
        result = 'package_busy' if exc.args[0] == 'package_busy' else 'repair-required'
    except (ValueError, KeyError, TypeError, OSError, EOFError):
        result = 'failed'
    finally:
        supervisor.package_commit = False

    if record['commit']:
        state['stale'] = True
        if result != 'changed':
            result = 'repair-required'
        try:
            with package_locks():
                record['after'] = evidence(record)
                transactions.audit()
                local = installed()
                expected = transactions.expected(state['installed']['packages'], batch)
                state['installed'] = local
                if transactions.expected(local['packages'], []) != expected:
                    result = 'repair-required'
                if result == 'changed':
                    stage('verifying')
                    manifest = refresh(store, state)
                    def identities(rows):
                        return sorted((p['name'], p['architecture'], p['installed']) for p in rows)
                    if (len(canonical(manifest)) > MAX_MANIFEST
                            or identities(manifest['packages']) != identities(expected)):
                        raise ValueError('Post-install inventory mismatch')
                    state.update(manifest=manifest, manifest_digest=digest(manifest), stale=False)
        except (transactions.Refused, OSError, ValueError, ScanError, KeyError):
            result = 'verification-failed' if record['phase'] == 'verifying' else 'repair-required'
        if result != 'changed':
            debt(state, job)
    if result in ('repair-required', 'verification-failed'):
        state['repair_required'] = True
    if result in ('plan_changed', 'integrity_failed', 'repair-required', 'verification-failed'):
        state.update(stale=True, next_check=None)
    finished = utc(now())
    decision = maintenance.complete(state, job, result, finished, end, restart='restart-daemon')
    record['overrun'] = finished >= end and not job['outside_window']
    record['outcome'] = result
    if result == 'changed':
        record['installed_digest'] = digest(state['installed']['packages'])
        record['authorization'] = {key: job[key] for key in ('id', 'revision', 'outside_window', 'expires')}
        record['authorization']['start'] = start.isoformat()
        record['authorization']['end'] = end.isoformat()
    if result in ('repair-required', 'verification-failed'):
        decision = result
    elif decision == 'changed':
        decision = 'locally-verified'
    state['schedule']['last_decision'] = decision
    record['phase'] = decision
    record['transitions'].append([decision, now()])
    state['active_job'].update(before=record['before'], after=record['after'],
                               plan_digest=record['digest'], committed=record['commit'], outcome=result,
                               attempt=record['attempt'])
    if len(canonical(state['active_job'])) > 12288:
        # Bound each of the 64 history entries. The latest transaction keeps
        # full version evidence even when its historical summary is compact.
        for key in ('before', 'after'):
            rows = state['active_job'][key] or []
            state['active_job'][key] = {'count': len(rows), 'digest': digest(rows)}
    finish(state, decision)
    store.commit(state)
