"""Journal-backed scheduler with optional isolated package transactions."""
import asyncio
from collections import Counter
from contextlib import contextmanager, ExitStack
import fcntl
import logging
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import threading
import time
from uuid import uuid4
from zoneinfo import ZoneInfo

from . import apt_worker, maintenance, installation, transactions
from .api import strict_json
from .state import canonical
from .update_policy import check_due, digest, fresh, now, paused, utc, validate, window
from .update_store import Busy, HISTORY, MAX_MANIFEST, UpdateStore


WORK = Path('/var/cache/ianitores-apt')
COMMANDS = {
    'architecture': ('/usr/bin/dpkg', '--print-architecture'),
    'audit': ('/usr/bin/dpkg', '--audit'),
    'dependencies': ('/usr/bin/python3', '-I', str(Path(apt_worker.__file__).resolve()), '--audit'),
    'installed': ('/usr/bin/dpkg-query', '-W',
                  '-f=${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\n'),
    'refresh': ('/usr/bin/apt-get', '-qq', 'update'),
    'candidates': ('/usr/bin/python3', '-I', str(Path(apt_worker.__file__).resolve())),
}


class ScanError(Exception):
    pass


def run(action, config=None):
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'}
    if config:
        env.update(APT_CONFIG=str(config), TMPDIR=str(WORK / 'tmp'))
    # These are read-only queries and metadata acquisition only. Never reuse
    # this timeout/kill path for a package transaction.
    deadline = time.monotonic() + (120 if action == 'refresh' else 30)
    isolated = os.getenv('IANITORES_REFRESH_CHILD') == '1'
    transaction = os.getenv('IANITORES_TRANSACTION_CHILD') == '1'
    diagnostics = subprocess.STDOUT if action in ('audit', 'refresh') else subprocess.DEVNULL
    preexec = None
    if transaction and config:
        from .transactions import acquisition_only
        preexec = acquisition_only
    with subprocess.Popen(COMMANDS[action], env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=diagnostics, close_fds=True,
                          preexec_fn=preexec, start_new_session=not isolated, umask=0o022) as process, selectors.DefaultSelector() as selector:
        output = bytearray()
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise ScanError('timeout')
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > MAX_MANIFEST:
                    raise ScanError('oversized')
            if process.wait(timeout=max(0, deadline - time.monotonic())):
                raise ScanError(action + '_failed')
            # apt-get -qq can exit zero even after falling back to root.
            if (isolated or transaction) and action == 'refresh' and output:
                raise ScanError('refresh_failed')
        except subprocess.TimeoutExpired:
            raise ScanError('timeout') from None
        finally:
            if process.returncode is None:
                try:
                    if isolated:
                        # The daemon reaps the worker and its entire private group.
                        os.killpg(os.getpid(), signal.SIGKILL)
                    else:
                        os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        return bytes(output)


@contextmanager
def package_locks():
    # APT list downloads use a separate directory and its own native lock.
    with ExitStack() as stack:
        for path in ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock', '/var/lib/apt/lists/lock'):
            try:
                stream = stack.enter_context(open(path, 'rb'))
            except FileNotFoundError:
                continue
            try:
                fcntl.lockf(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except (PermissionError, BlockingIOError):
                raise ScanError('package_busy') from None
        yield


def installed():
    rows = []
    for line in run('installed').decode().splitlines():
        flags, name, arch, version = line.split('\t')
        if flags[1] in 'nc':
            continue
        if flags[1:] != 'i ':
            raise ScanError('dpkg_incomplete')
        rows.append({'name': name, 'architecture': arch, 'installed': version, 'held': flags[0] == 'h'})
    if not rows:
        raise ScanError('empty_inventory')
    return {'release': apt_worker.system(), 'architecture': run('architecture').decode().strip(),
            'packages': rows, 'observed_at': now()}


def candidates(local):
    # Milestone A: the serving image cannot run APT. Do not retry as root
    # without sandboxing or change the container's capability set.
    if not (WORK / 'tmp').is_dir() or not Path('/etc/apt/apt.conf.d/99ianitores').is_file():
        raise ScanError('refresh_unavailable')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        directory = Path(tmp)
        directory.chmod(0o755)
        try:
            apt_worker.sources(directory)
        except (ValueError, OSError):
            raise ScanError('sources_rejected') from None
        for path in directory.iterdir():
            path.chmod(0o755 if path.is_dir() else 0o644)
        config = directory / 'apt.conf'
        run('refresh', config)
        solved = strict_json(run('candidates', config))
        rows = solved['packages']
    def identities(items):
        return sorted((row['name'], row['architecture'], row['installed']) for row in items)
    if identities(local['packages']) != identities(rows):
        raise ScanError('incomplete_inventory')
    counts = Counter(row['status'] for row in rows)
    return {'checked_at': now(), 'architecture': local['architecture'], 'release': local['release'],
            'packages': rows, 'batches': solved['batches'], 'anchor_review': solved['anchor_review'],
            'coverage': {key: counts[key] for key in
                ('current', 'security', 'stable', 'held', 'phased', 'blocked', 'unsupported', 'unknown')},
            'download_bytes': sum(row['bytes'] for row in rows if row['status'] in ('security', 'stable'))}


def finish(state, result):
    state['sequence'] += 1
    event = {**state['active_job'], 'sequence': state['sequence'], 'result': result,
             'revision': state['policy']['revision'], 'slot': (state['schedule']['pending'] or {}).get('slot'),
             'finished_at': now(), 'manifest_digest': state['manifest_digest'] if result == 'checked' else None}
    state['history'] = (state['history'] + [event])[-HISTORY:]
    state['last_result'] = event
    state['active_job'] = None


class UpdateEngine:
    def __init__(self, root, owner, generation):
        self.store = UpdateStore(root, owner, generation)
        self.node = owner['daemon_id']
        self.enrollment = owner['enrollment_id']
        self.wake = asyncio.Event()
        self.local = maintenance.ceiling()
        self.clock = maintenance.Clock()
        self.admission_lock = threading.Lock()
        self.preparing = None
        self.cancelled = False

    def worker_lost(self):
        # A concurrent scan will also observe EOF and mark its result stale.
        for _ in range(20):
            try:
                with self.store.locked() as state:
                    state['stale'] = True
                    state['schedule']['last_decision'] = 'worker_unavailable'
                    self.store.commit(state)
                return
            except Busy:
                time.sleep(.1)
            except (OSError, ValueError):
                return

    def accept_policy(self, policy, *, cursor=None):
        validate(policy)
        with self.store.locked() as state:
            revision = state['policy']['revision']
            if policy['revision'] < revision or (policy['revision'] == revision and policy != state['policy']):
                raise ValueError('Stale or conflicting policy')
            if policy['revision'] > revision:
                if cursor is not None and cursor != state['sequence']:
                    raise ValueError('History changed')
                if state['active_job']:
                    raise Busy
                if state['schedule']['pending']:
                    self._resolve(state, 'superseded')
                state.update(policy=policy, policy_hash=digest(policy), pause=policy['pause'], grant=None,
                             next_check=None, next_install=None)
                state['schedule'].update(retries=0, slot_retry=None, last_decision=None)
                self.store.commit(state)
            return {'revision': policy['revision'], 'hash': state['policy_hash']}

    def submit(self, job):
        with self.store.locked() as state:
            maintenance.request(state, job, utc(now()))
            self.store.commit(state)

    @staticmethod
    def _resolve(state, result):
        job = state['schedule']['pending']
        if 'slot' in job:
            state['last_slot'] = job['slot']
        state['active_job'] = {'id': job['id'], 'action': job['action'], 'started_at': now()}
        finish(state, result)
        state['schedule'].update(pending=None, slot_retry=None, last_decision=result)

    def cancel(self, ident):
        with self.admission_lock:
            if self.preparing == ident:
                self.cancelled = True
                return
        with self.store.locked() as state:
            job = state['schedule']['pending']
            if state['active_job'] or not job or job['id'] != ident:
                raise ValueError('No cancellable job')
            self._resolve(state, 'cancelled')
            self.store.commit(state)

    def status(self, cursor=0):
        with self.store.locked() as state:
            manifest = state['manifest']
            at, policy = utc(now()), state['policy']
            stale = bool(state['active_job'] or state['stale'] or not manifest
                         or not fresh(manifest['checked_at'], at.isoformat(), policy))
            _, start, end = window(policy, self.node, at, state['last_slot'])
            mode = maintenance.limit(policy, self.local)
            return {'installed': state['installed'], 'manifest': manifest, 'stale': stale,
                    'policy': policy, 'policy_hash': state['policy_hash'], 'ceiling': self.local,
                    'policy_blocked': mode != policy['mode'], 'paused': paused(policy, at),
                    'installation_available': installation.available() and not state['repair_required'],
                    'transaction': state['transaction'], 'repair_required': state['repair_required'],
                    'plan': transactions.preview(state) if not stale and 'packages' in manifest else None,
                    'next_check': state['next_check'],
                    'window_utc': start.isoformat(), 'window_end': end.isoformat(),
                    'window_local': start.astimezone(ZoneInfo(policy['timezone'])).isoformat(),
                    'pending': state['schedule']['pending'], 'decision': state['schedule']['last_decision'],
                    'restart_debt': state['restart_debt'],
                    'restart': state['restart'],
                    'manifest_digest': state['manifest_digest'] if not stale else None,
                    'last_result': state['last_result'], 'history': self.store.events(state, cursor)}

    def scan(self, refresh=False, boot_id=None, scheduled=False, manual_id=None):
        with self.store.locked() as state:
            if boot_id or (state['active_job'] and state['active_job']['action'] == 'install'):
                installation.recover(self.store, state)
            if self.local == 'off':
                return 'disabled'
            if scheduled and state['next_check'] and utc(state['next_check']) > utc(now()):
                return 'not_due'
            if manual_id:
                pending = state['schedule']['pending']
                if not pending or pending['id'] != manual_id or pending['action'] != 'check':
                    return 'cancelled'
                if utc(pending['expires']) <= utc(now()):
                    self._resolve(state, 'expired')
                    self.store.commit(state)
                    return 'expired'
                state['schedule']['pending'] = None
            if state['active_job']:
                state['stale'] = True
                finish(state, 'interrupted')
            if boot_id and state['after_boot'] != boot_id:
                state['before_boot'], state['after_boot'] = state['after_boot'], boot_id
            preserve_due = bool(boot_id and state['next_check'] and utc(state['next_check']) > utc(now())
                                and (state['schedule']['retries'] or (not state['stale'] and state['manifest']
                                     and fresh(state['manifest']['checked_at'], now(), state['policy']))))
            if preserve_due:
                refresh = False
            state['active_job'] = {'id': manual_id or str(uuid4()), 'started_at': now(),
                                   'action': 'refresh' if refresh else 'installed'}
            self.store.commit(state)
            try:
                with package_locks():
                    local = installed()
                    if len(canonical(local)) > MAX_MANIFEST:
                        raise ScanError('oversized')
                    previous = state['installed']
                    if not previous or previous['packages'] != local['packages']:
                        state['stale'] = True
                    state['installed'] = local
                    result = 'installed_only'
                    if refresh:
                        if Path('/etc/ianitores-isolated').exists():
                            from .package_channel import refresh as isolated_refresh
                            manifest = isolated_refresh(self.store, state)
                            keys = ('name', 'architecture', 'installed')
                            def identities(rows):
                                return sorted(tuple(row[k] for k in keys) for row in rows)
                            if identities(local['packages']) != identities(manifest['packages']):
                                raise ScanError('incomplete_inventory')
                        else:
                            manifest = candidates(local)
                        if len(canonical(manifest)) > MAX_MANIFEST:
                            raise ScanError('oversized')
                        state.update(manifest=manifest, manifest_digest=digest(manifest), stale=False)
                        result = 'checked'
            except ScanError as error:
                result = error.args[0]
                state['stale'] = True
            except (OSError, ValueError, TypeError, KeyError):
                result = 'inventory_failed'
                state['stale'] = True
            finish(state, result)
            count = state['schedule']['retries']
            transient = result in ('refresh_failed', 'timeout', 'package_busy', 'candidates_failed')
            count = count + 1 if transient and count < 3 else 0
            if not preserve_due:
                state['schedule']['retries'] = count
                state['next_check'] = check_due(state['policy'], self.node, utc(now()), count).isoformat()
            self.store.commit(state)
            return result

    def tick(self, supervisor, grant=None, *, refreshed_job=None):
        """One off-loop maintenance pass, independent of controller connectivity."""
        if supervisor.revoked or supervisor.closing or self.local == 'off':
            return
        at = utc(now())
        manual_id = None
        refresh_job = None
        with self.store.locked() as state:
            schedule = state['schedule']
            suspect = self.clock.suspect(at, schedule['clock_floor'])
            due = not state['next_check'] or at >= utc(state['next_check'])
            previous = digest([schedule, state['next_install']])
            job, _, start, end = maintenance.plan(state, self.node, at, self.local)
            state['next_install'] = start.isoformat() if state['policy']['mode'] != 'check' else None
            if job:
                disk = os.statvfs(self.store.root)
                credentials = supervisor.credentials
                deadlines = ((credentials.state or {}).get('trust_deadline'),
                             credentials.owner.get('token_rotation', {}).get('deadline'))
                conflict = (supervisor.lock.locked() or credentials.lock.locked()
                            or any(deadline and utc(deadline) > at for deadline in deadlines))
                reason = maintenance.blocked(
                    state, job, self.node, at, self.local, start, end, suspect=suspect, conflict=conflict,
                    grant=grant, generation=self.store.generation,
                    required_bytes=0,  # Exact batch size is checked after the fresh solve.
                    free_bytes=disk.f_bavail * disk.f_frsize, free_inodes=disk.f_favail)
                if reason == 'expired':
                    self._resolve(state, reason)
                elif job['action'] == 'check':
                    manual_id = job['id']
                elif schedule['slot_retry'] and at < utc(schedule['slot_retry']):
                    schedule['last_decision'] = 'retry_wait'
                elif (job['action'] == 'install' and installation.available()
                      and state['policy']['restart'] in ('manual', 'next-window')):
                    schedule['last_decision'] = 'restart_ack_required'
                elif (job['action'] == 'install' and installation.available() and 'slot' in job
                      and reason in (None, 'inventory_stale') and refreshed_job != job['id']):
                    refresh_job = job['id']
                    schedule['last_decision'] = 'checking'
                elif reason:
                    schedule['last_decision'] = reason
                elif job['action'] == 'restart-daemon' and getattr(supervisor, 'replace', None) is not None:
                    schedule['last_decision'] = 'restart-pending' if state['restart_debt'] else 'no-restart-due'
                elif job['action'] == 'install' and installation.available() and not due:
                    with self.admission_lock:
                        self.preparing, self.cancelled = job['id'], False
                    try:
                        installation.execute(self, state, supervisor, grant, job, start, end)
                    finally:
                        with self.admission_lock:
                            self.preparing = None
                    return
                else:
                    # Check-only or legacy deployments have no lifecycle executor.
                    try:
                        with package_locks():
                            schedule['last_decision'] = 'executor_unavailable'
                    except ScanError:
                        schedule['last_decision'] = 'package_busy'
            if suspect:
                schedule['last_decision'] = 'clock_suspect'
            elif not schedule['clock_floor'] or (at - utc(schedule['clock_floor'])).total_seconds() >= 300:
                schedule['clock_floor'] = at.isoformat()
            if previous != digest([schedule, state['next_install']]):
                self.store.commit(state)
        if refresh_job:
            if self.scan(refresh=True) == 'checked':
                return self.tick(supervisor, grant, refreshed_job=refresh_job)
            with self.store.locked() as state:
                pending = state['schedule']['pending']
                if pending and pending['id'] == refresh_job:
                    state['schedule']['last_decision'] = maintenance.complete(
                        state, pending, 'transient', utc(now()), end)
                    self.store.commit(state)
        elif manual_id or due:
            self.scan(refresh=True, scheduled=not manual_id, manual_id=manual_id)


async def startup(supervisor, owner):
    if supervisor.revoked:
        return
    try:
        supervisor.updates = UpdateEngine(supervisor.store.path.parent, owner, supervisor.generation)
        engine = supervisor.updates
        if engine.local == 'off':
            with engine.store.locked():
                pass  # Initialize the bound checkpoint for disabled capability reports.
            return
        first = True
        while not supervisor.revoked and not supervisor.closing:
            engine.wake.clear()
            try:
                if first:
                    with engine.store.locked() as state:
                        resuming = (state['restart'] or {}).get('phase') == 'restarting'
                    await asyncio.to_thread(engine.scan, boot_id=supervisor.boot_id, refresh=not resuming)
                    if getattr(supervisor, 'replace', None) is not None:
                        from .restart import verify
                        await verify(engine, supervisor)
                    first = False
                with engine.store.locked(read_only=True) as state:
                    grant = state['grant']
                await asyncio.to_thread(engine.tick, supervisor, grant)
                if getattr(supervisor, 'replace', None) is not None:
                    from .restart import prepare
                    if await prepare(engine, supervisor, grant):
                        supervisor.replace.set()
                        return
            except Busy:
                pass
            try:
                await asyncio.wait_for(engine.wake.wait(), 30)
            except TimeoutError:
                pass
    except Exception:
        # Do not let a damaged optional journal disable VPN restoration.
        logging.error('Local package inventory unavailable; check update journal')
