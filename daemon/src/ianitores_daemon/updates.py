"""Local-only package inspection. No installer, scheduler or HTTP endpoints."""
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
import time
from uuid import uuid4

from . import apt_worker
from .api import strict_json
from .state import canonical
from .update_policy import digest, fresh, now
from .update_store import Busy, HISTORY, MAX_MANIFEST, UpdateStore


WORK = Path('/var/cache/ianitores-apt')
COMMANDS = {
    'architecture': ('/usr/bin/dpkg', '--print-architecture'),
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
    with subprocess.Popen(COMMANDS[action], env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
                          start_new_session=True, umask=0o022) as process, selectors.DefaultSelector() as selector:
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
        except subprocess.TimeoutExpired:
            raise ScanError('timeout') from None
        finally:
            if process.returncode is None:
                try:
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
        rows = strict_json(run('candidates', config))
    def identities(items):
        return sorted((row['name'], row['architecture'], row['installed']) for row in items)
    if identities(local['packages']) != identities(rows):
        raise ScanError('incomplete_inventory')
    counts = Counter(row['status'] for row in rows)
    return {'checked_at': now(), 'architecture': local['architecture'], 'release': local['release'],
            'packages': rows, 'coverage': {key: counts[key] for key in
                ('current', 'security', 'stable', 'held', 'phased', 'blocked', 'unsupported', 'unknown')},
            'download_bytes': sum(row['bytes'] for row in rows if row['status'] in ('security', 'stable'))}


def finish(state, result):
    state['sequence'] += 1
    event = {**state['active_job'], 'sequence': state['sequence'], 'result': result,
             'finished_at': now(), 'manifest_digest': state['manifest_digest'] if result == 'checked' else None}
    state['history'] = (state['history'] + [event])[-HISTORY:]
    state['last_result'] = event
    state['active_job'] = None


class UpdateEngine:
    def __init__(self, root, owner, generation):
        self.store = UpdateStore(root, owner, generation)

    def status(self, cursor=0):
        with self.store.locked() as state:
            manifest = state['manifest']
            stale = bool(state['active_job'] or state['stale'] or not manifest or not fresh(manifest['checked_at'], now()))
            return {'installed': state['installed'], 'manifest': manifest, 'stale': stale,
                    'manifest_digest': state['manifest_digest'] if not stale else None,
                    'last_result': state['last_result'], 'history': self.store.events(state, cursor)}

    def scan(self, refresh=False, boot_id=None):
        with self.store.locked() as state:
            if state['active_job']:
                state['stale'] = True
                finish(state, 'interrupted')
            if boot_id and state['after_boot'] != boot_id:
                state['before_boot'], state['after_boot'] = state['after_boot'], boot_id
            state['active_job'] = {'id': str(uuid4()), 'started_at': now(),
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
            self.store.commit(state)
            return result


async def startup(supervisor, owner):
    if supervisor.revoked:
        return
    try:
        supervisor.updates = UpdateEngine(supervisor.store.path.parent, owner, supervisor.generation)
        await asyncio.to_thread(supervisor.updates.scan, boot_id=supervisor.boot_id)
    except Busy:
        pass  # An explicit local check already owns the maintenance lock.
    except Exception:
        # Do not let a damaged optional journal disable VPN restoration.
        logging.error('Local package inventory unavailable; check update journal')
