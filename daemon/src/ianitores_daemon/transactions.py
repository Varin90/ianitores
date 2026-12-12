"""Exact native Ubuntu batches, isolated acquisition and offline commit."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
import pwd
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from . import apt_worker, isolation
from .api import strict_json
from .config import fields
from .package_channel import Gate, receive
from .state import canonical
from .update_policy import digest


MIB = 1024**2
ENABLE = Path('/usr/local/ianitores-install')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'}


def select(solved, mode, revision):
    """Same policy for UI preview and worker re-resolution; no requested package names."""
    rows = solved['packages']
    batch = solved.get('batches', {}).get(mode, [])
    chosen = {(p['name'], p['architecture']) for p in batch}
    allowed = apt_worker.SUITES if mode == 'stable' else apt_worker.SUITES[:2]
    if len(chosen) != len(batch) or any(
            not re.fullmatch('[a-f0-9]{64}', p['sha256'] or '')
            or not any(s in allowed and c in apt_worker.COMPONENTS for s, c in p['origins'])
            for p in batch):
        raise ValueError('Invalid native solution')
    blocked = [p['name'] + ':' + p['architecture'] for p in rows if (p['name'], p['architecture']) not in chosen and
               (p['security_version'] or p['status'] in ('security', 'blocked', 'unknown')
                or mode == 'stable' and p['status'] in ('stable', 'phased', 'held'))]
    body = {'revision': revision, 'mode': mode, 'batch': batch, 'blocked': blocked,
            'bytes': sum(p['bytes'] for p in batch), 'unpacked': sum(p['unpacked'] for p in batch),
            'inventory': digest(rows)}
    return {**body, 'digest': digest(body)}


def preview(state):
    manifest = state['manifest']
    if not manifest:
        return None
    policy = state['policy']
    return select(manifest, policy['mode'], policy['revision'])


class Refused(Exception):
    pass


def space(row, downloaded=False, entries=0):
    for path, needed, reserve in (('/', row['unpacked'] * 3 + row['bytes'], 128*MIB),
                                  (isolation.SCRATCH, 0 if downloaded else row['bytes'], 8*MIB)):
        disk = os.statvfs(path)
        inodes = entries * 2 if path == '/' else len(row['batch']) * 2
        if disk.f_bavail * disk.f_frsize < needed + reserve or disk.f_favail < 1024 + inodes:
            raise Refused('space_required')


@contextmanager
def frontend():
    with open('/var/lib/dpkg/lock-frontend', 'r+b') as stream:
        try:
            fcntl.lockf(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused('package_busy') from None
        yield


def audit():
    from .updates import run, ScanError
    try:
        if run('audit'):
            raise Refused('repair-required')
        run('dependencies')
    except ScanError:
        raise Refused('repair-required') from None


def check_archive(archive, row):
    if archive.is_symlink() or archive.stat().st_size != row['bytes']:
        raise Refused('integrity_failed')
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != row['sha256']:
            raise Refused('integrity_failed')
    count = 0
    configs = set()
    with subprocess.Popen(['/usr/bin/dpkg-deb', '--fsys-tarfile', str(archive)], env=ENV,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        with tarfile.open(fileobj=child.stdout, mode='r|') as files:
            for entry in files:
                path = Path('/') / entry.name
                count += 1
                if path.is_relative_to('/etc') and not entry.isdir():
                    configs.add(Path(str(path) + '.dpkg-dist'))
                if ('..' in path.parts or not entry.isdir() and any(
                        path.is_relative_to(root) for root in (*isolation.PROTECTED,
                        '/usr/sbin/policy-rc.d', '/var/lib/ianitores-daemon', '/run/ianitores'))):
                    raise Refused('unsupported_payload')
        child.stdout.read()
        if child.wait():
            raise Refused('integrity_failed')
    return count, configs


def native(config, plan, install):
    env = dict(ENV, APT_CONFIG=str(config), TMPDIR=isolation.SCRATCH + '/tmp',
               DPKG_FRONTEND_LOCKED='true', NEEDRESTART_MODE='l')
    action = '--commit' if install else '--download'
    result = subprocess.run(['/usr/bin/python3', '-I', apt_worker.__file__, action, plan['mode']],
                            input=canonical(plan['batch']), env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, timeout=None if install else 120,
                            preexec_fn=None if install else acquisition_only)
    return result.returncode or bool(result.stderr)


def expected(packages, batch):
    by_id = {(p['name'], p['architecture']): p for p in packages}
    for row in batch:
        key = row['name'], row['architecture']
        if by_id.get(key, {}).get('installed') != row['installed']:
            raise Refused('plan_changed')
        by_id[key] = dict(name=key[0], architecture=key[1], installed=row['candidate'], held=False)
    return sorted(by_id.values(), key=lambda p: (p['name'], p['architecture']))


def perform(request, exchange):
    from .updates import run, installed, ScanError
    with tempfile.TemporaryDirectory(dir=isolation.SCRATCH) as tmp:
        directory = Path(tmp)
        directory.chmod(0o755)
        apt_worker.sources(directory)
        config = directory / 'apt.conf'
        try:
            run('refresh', config)
        except ScanError:
            raise Refused('transient') from None
        rows = strict_json(run('candidates', config))
        local = installed()
        plan = select(rows, request['mode'], request['revision'])
        if plan['digest'] != request['digest'] or not plan['batch']:
            raise Refused('plan_changed')
        space(plan)
        exchange('downloading')
        download = directory / 'archives'
        download.mkdir()
        download.chmod(0o755)
        partial = download / 'partial'
        partial.mkdir(mode=0o700)
        os.chown(partial, pwd.getpwnam('_apt').pw_uid, 0)
        if native(config, plan, False):
            raise Refused('transient')
        download.chmod(0o700)
        remaining = {p['sha256']: p for p in plan['batch']}
        entries = 0
        configs = set()
        for archive in download.glob('*.deb'):
            if archive.is_symlink() or not archive.is_file() or archive.stat().st_nlink != 1:
                raise Refused('integrity_failed')
            with archive.open('rb') as stream:
                row = remaining.pop(hashlib.file_digest(stream, 'sha256').hexdigest(), None)
            if not row:
                raise Refused('integrity_failed')
            count, paths = check_archive(archive, row)
            entries += count
            configs.update(paths)
        if remaining:
            raise Refused('integrity_failed')
        with frontend():
            audit()
            if (installed()['packages'] != local['packages']
                    or strict_json(run('candidates', config)) != rows):
                raise Refused('plan_changed')
            space(plan, downloaded=True, entries=entries)
            isolation.verify_filesystem(transaction=True)
            target = expected(local['packages'], plan['batch'])
            exchange('ready')
            code = native(config, plan, True)
            exchange('auditing')
            audit()
            isolation.verify_filesystem(transaction=True)
            if code or expected(installed()['packages'], []) != target or any(p.exists() for p in configs):
                raise Refused('repair-required')
            return 'changed'


def acquisition_only():
    # Single-threaded worker only. Stack the read-only profile on network tools.
    isolation.sandbox(True)


def serve(sock, pid, ceiling):
    from .updates import ScanError
    gate = Gate(ceiling)
    sock.send(b'ready')
    while True:
        sock.settimeout(None)
        try:
            request = strict_json(receive(sock, pid, 1024))
            fields(request, ('v', 'action', 'owner', 'revision', 'sequence', 'job', 'expires', 'digest', 'mode'))
            if (request['action'] != 'install' or request['mode'] not in ('security', 'stable')
                    or ceiling not in ('security', 'stable') or ceiling == 'security' and request['mode'] != ceiling
                    or not re.fullmatch('[a-f0-9]{64}', request['digest'])):
                raise ValueError
            gate.accept({k: v for k, v in request.items() if k not in ('mode', 'digest')}, action='install')
        except EOFError:
            return
        except (ValueError, KeyError, TypeError):
            sock.send(b'rejected')
            continue

        def exchange(phase):
            sock.settimeout(15)
            sock.send(canonical({'job': request['job'], 'phase': phase}))
            ack = strict_json(receive(sock, pid, 512))
            if ack != {'phase': phase, 'digest': request['digest'], 'job': request['job']}:
                raise Refused('cancelled')

        try:
            result = perform(request, exchange)
        except Refused as exc:
            result = exc.args[0]
        except (ScanError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
            result = 'failed'
        sock.send(canonical({'job': request['job'], 'result': result}))
