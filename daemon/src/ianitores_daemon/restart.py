"""Durable, local restart admission and proof of replacement."""
import asyncio
from dataclasses import replace
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from uuid import uuid4

from . import isolation, maintenance, transactions
from .api import strict_json, tls_context
from .config import Settings
from .state import SnapshotStore
from .update_policy import digest, now, utc, window


def preflight():
    """Fresh interpreter, no provisioning, persistent writes or listeners."""
    from . import bundles, pki
    from .supervisor import Supervisor
    from .credentials import Credentials
    from .enrollment import STATE
    from .updates import installed, package_locks
    isolation.current_runtime()
    owner = strict_json((STATE / 'identity.json').read_bytes())
    settings = replace(Settings.environment(), client_id=owner['client_id'], peer_token=owner['token'],
                       state_token=owner.get('state_token') or owner['token'])
    if (STATE / 'revoked.json').exists():
        raise ValueError
    credentials = Credentials(owner, SimpleNamespace(settings=settings), STATE / 'identity.json')
    if credentials.state:
        settings = replace(settings, ca=str(STATE / 'control-trust.pem'))
    tls_context(settings)
    if any(Path(path).read_bytes() != owner[key].encode()
           for path, key in ((settings.cert, 'cert'), (settings.key, 'key'))):
        raise ValueError
    snapshot = SnapshotStore(settings.state, settings.client_id + ':' + settings.state_token).load()
    if snapshot:
        desired = {}
        for bundle in snapshot['instances']:
            ident, body = bundles.unpack(bundle, settings)
            if ident in desired:
                raise ValueError('Duplicate instance')
            desired[ident] = body
            if body['desired_state'] != 'deleted':
                pki.check(body['config']['pki'], require_current=False,
                          allowed=credentials.instance_trust(ident, historical=True))
        for ident, body in desired.items():
            if body['desired_state'] != 'deleted':
                Supervisor.check_overlap(ident, body['config'], desired)
    for binary in ('openvpn', 'iptables', 'ip6tables', 'ip'):
        subprocess.run(['/usr/sbin/' + binary, '-V' if binary == 'ip' else '--version'], check=True, timeout=5,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with package_locks():
        transactions.audit()
        print(digest([digest(snapshot) if snapshot else None, installed()['packages']]))


def check(expected):
    try:
        result = subprocess.run(['/usr/bin/python3', '-B', '-P', '-m', 'ianitores_daemon.restart'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=25)
        return result.returncode == 0 and result.stdout.strip() == expected.encode()
    except (OSError, subprocess.SubprocessError):
        return False


def process(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    if fields[0] == 'Z':
        raise ValueError('Dead process')
    return [pid, int(fields[19])]


def identities(supervisor):
    roles = {'daemon': process(os.getpid())}
    for role in ('PACKAGE', 'TRANSACTION'):
        key = f'IANITORES_{role}_PID'
        if key in os.environ:
            roles[role] = process(int(os.environ[key]))
    for ident, item in supervisor.instances.items():
        if item.process and item.process.returncode is None:
            roles[ident] = process(item.process.pid)
    return roles


def intent(supervisor):
    return {i: [body['revision'], body['desired_state']] for i, body in supervisor.desired.items()}


def admission(engine, supervisor, state, grant=None):
    policy = state['policy']
    at = utc(now())
    pending = state['schedule']['pending']
    debt = state['restart_debt']
    record = state['restart']
    if (not debt or state['active_job'] or state['repair_required'] or not state['installed']
            or supervisor.closing or supervisor.revoked or getattr(supervisor, 'maintenance_stop', False)
            or supervisor.generation != engine.store.generation or supervisor.credentials.lock.locked()
            or policy['restart'] in ('manual', 'next-window')):
        return None
    if pending and pending['action'] == 'restart-daemon':
        job = pending
        _, start, end = window(policy, engine.node, at, state['last_slot'])
    elif not pending:
        auth = (state['transaction'] or {}).get('authorization')
        if not auth or auth['id'] != debt['job']:
            return None
        job = dict(auth, action='restart-daemon')
        start, end = utc(job['start']), utc(job['end'])
    else:
        return None
    if not job['outside_window'] and (end - at).total_seconds() < 45:
        return None
    if record and record['job'] == debt['job'] and (
            not pending or 'slot' in job or job['id'] == record['request'] or record['attempt'] >= 3):
        return None
    credentials = supervisor.credentials
    deadlines = ((credentials.state or {}).get('trust_deadline'),
                 credentials.owner.get('token_rotation', {}).get('deadline'))
    if maintenance.blocked(state, job, engine.node, at, engine.local, start, end,
                           suspect=engine.clock.suspect(at, state['schedule']['clock_floor']),
                           conflict=any(d and utc(d) > at for d in deadlines), grant=grant,
                           generation=supervisor.generation, required_bytes=0, free_bytes=0, free_inodes=0):
        return None
    return job


def save(engine, state, phase):
    from .updates import finish
    record = state['restart']
    record.update(phase=phase, updated_at=now())
    state['schedule']['last_decision'] = phase
    state['active_job'] = dict(id=str(uuid4()), action='restart-daemon', job=record['job'],
                               request=record['request'], attempt=record['attempt'], started_at=record['started_at'])
    finish(state, phase)
    engine.store.commit(state)


async def prepare(engine, supervisor, grant=None):
    async with supervisor.lock:
        with engine.store.locked() as state:
            job = admission(engine, supervisor, state, grant)
            if not job:
                return False
            expected = digest([supervisor.snapshot_hash, state['installed']['packages']])
            expected_owner = digest(supervisor.credentials.owner)
    passed = await asyncio.to_thread(check, expected)
    async with supervisor.lock:
        with engine.store.locked() as state:
            if (admission(engine, supervisor, state, grant) != job
                    or digest([supervisor.snapshot_hash, state['installed']['packages']]) != expected
                    or digest(supervisor.credentials.owner) != expected_owner):
                return False
            old = state['restart']
            source = state['restart_debt']['job']
            transaction = state['transaction'] or {}
            if transaction.get('job') == source and transaction.get('installed_digest'):
                passed = passed and transaction['installed_digest'] == digest(state['installed']['packages'])
            attempt = old['attempt'] + 1 if old and old['job'] == source else 1
            if 'slot' in job:
                state['last_slot'] = job['slot']
            state['schedule'].update(pending=None, slot_retry=None)
            record = state['restart'] = dict(job=source, request=job['id'], attempt=attempt,
                started_at=now(), boot=supervisor.boot_id, launch=os.environ['IANITORES_LAUNCH_ID'],
                packages=digest(state['installed']['packages']), desired=intent(supervisor),
                unhealthy=[i for i in supervisor.desired if supervisor.status(i)['observed_state'] == 'failed'])
            try:
                record['before'] = identities(supervisor)
            except (OSError, ValueError):
                passed = False
            if not passed:
                save(engine, state, 'preflight-failed')
                return False
            save(engine, state, 'restarting')
            supervisor.package_commit = True
            return True


async def observe(supervisor, record):
    from .__main__ import healthcheck
    from .network import command
    if await healthcheck() or supervisor.network.discovery_error:
        return None
    async with supervisor.lock:
        if supervisor.revoked or supervisor.closing or supervisor.credentials.lock.locked():
            return None
        roles = identities(supervisor)
        for key, old in record['before'].items():
            if key in ('daemon', 'PACKAGE', 'TRANSACTION') and key not in roles:
                return None
            if roles.get(key) == old:
                return None
        desired = intent(supervisor)
        for ident, (revision, wanted) in record['desired'].items():
            if (ident not in desired or desired[ident][0] < revision
                    or desired[ident][0] == revision and desired[ident][1] != wanted):
                return None
        rules = []
        for ident, (revision, wanted) in desired.items():
            item = supervisor.instances.get(ident)
            running = wanted == 'running'
            if (not item or item.applied != revision or item.error
                    or running and (not item.ready.is_set() or item.admission and item.admission.done())
                    or item.observed != ('running' if running else 'stopped')
                    or running != (ident in roles) or running != bool(supervisor.network.rules.get(ident))):
                return None
            if running:
                supervisor.network.validate(supervisor.desired[ident]['config'])
                if not Path(f'/proc/{item.process.pid}/exe').samefile('/usr/sbin/openvpn'):
                    return None
                rules.extend(supervisor.network.rules[ident])
    # Do not delay access withdrawal behind external firewall checks.
    for binary, table, chain, args in rules:
        await command(binary, '-w', '1', '-t', table, '-C', chain, *args)
    async with supervisor.lock:
        if supervisor.revoked or supervisor.closing or desired != intent(supervisor) or roles != identities(supervisor):
            return None
        return roles, desired, supervisor.last_tick


async def verify(engine, supervisor):
    from .updates import installed, package_locks
    with engine.store.locked() as state:
        record = state['restart']
        if not record or record['phase'] != 'restarting':
            return
        valid = (state['restart_debt'] and state['restart_debt']['job'] == record['job']
                 and not state['repair_required'] and record['boot'] != supervisor.boot_id
                 and record['launch'] != os.environ['IANITORES_LAUNCH_ID'])
    phase = 'restart-verification-failed'
    try:
        if valid:
            isolation.current_runtime()
            def audit():
                with package_locks():
                    transactions.audit()
                    if digest(installed()['packages']) != record['packages']:
                        raise ValueError('Package drift')
            await asyncio.to_thread(audit)
            previous = None
            async with asyncio.timeout(35):
                while True:
                    sample = await observe(supervisor, record)
                    if sample and previous and sample[:2] == previous[:2] and sample[2] > previous[2]:
                        record.update(after=sample[0], restored=sample[1], new_boot=supervisor.boot_id,
                                      new_launch=os.environ['IANITORES_LAUNCH_ID'],
                                      launch_attempt=int(os.environ.get('IANITORES_LAUNCH_ATTEMPT', '0')))
                        phase = 'locally-verified' if not record['unhealthy'] else 'restart-exceptions'
                        break
                    previous = sample
                    await asyncio.sleep(1)
    except Exception:
        phase = 'restart-verification-failed'
    with engine.store.locked() as state:
        if state['restart']['phase'] != 'restarting' or state['restart']['job'] != record['job']:
            return
        state['restart'] = record
        if phase == 'locally-verified':
            state['restart_debt'] = None
        save(engine, state, phase)


if __name__ == '__main__':
    preflight()
