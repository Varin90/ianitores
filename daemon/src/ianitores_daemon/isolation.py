"""Linux-only restrictions for the opt-in package qualification images."""
import ctypes as c
import os
from pathlib import Path
import platform


libc = c.CDLL(None, use_errno=True)
NET_ADMIN = 1 << 12
SETPCAP = 1 << 8
PACKAGE = sum(1 << bit for bit in (0, 1, 3, 6, 7))
SCRATCH = '/var/cache/ianitores-apt'
PROTECTED = ('/usr/local', '/etc/apt', '/etc/dpkg', '/usr/share/keyrings')
if Path('/usr/local/ianitores-install').is_file():
    PROTECTED = ('/usr/local', '/etc/apt/sources.list.d', '/etc/apt/preferences.d')
BOOTSTRAP = '/usr/local/bin/ianitores-bootstrap'
# C.2: bsdutils payload plus dpkg bookkeeping. No general /usr or /etc grant.
TRANSACTION_DIRS = ('/usr/bin', '/usr/share/bash-completion/completions',
                    '/usr/share/doc/bsdutils', '/usr/share/lintian/overrides', '/var/lib/dpkg')


def verify_filesystem(transaction=False):
    writable = Path('/usr/local/ianitores-writable').is_file()
    if writable:
        if Path('/usr/sbin/policy-rc.d').resolve(strict=True) != Path('/usr/local/bin/policy-rc.d'):
            raise PermissionError('Missing service-start policy')
        if os.statvfs('/').f_flag & os.ST_RDONLY:
            raise PermissionError('Writable qualification layer required')
        for path in PROTECTED:
            if not os.path.ismount(path) or not os.statvfs(path).f_flag & os.ST_RDONLY:
                raise PermissionError('Missing read-only trust mount: ' + path)
        bootstrap = () if Path('/usr/local/ianitores-install').exists() else (BOOTSTRAP,)
        keyring = '/usr/share/keyrings/ubuntu-archive-keyring.gpg' if bootstrap else '/usr/local/ubuntu.gpg'
        for path in (*bootstrap, __file__, '/usr/local/bin/ianitores-daemon', '/usr/sbin/policy-rc.d',
                     '/etc/apt/sources.list.d/ubuntu.sources', keyring):
            if not os.statvfs(path).f_flag & os.ST_RDONLY:
                raise PermissionError('Writable bootstrap or trust file')
    elif transaction or not os.statvfs('/').f_flag & os.ST_RDONLY:
        raise PermissionError('Read-only qualification root required')
    scratch = os.statvfs(SCRATCH)
    if (not os.path.ismount(SCRATCH) or not scratch.f_flag & os.ST_NOEXEC
            or scratch.f_blocks * scratch.f_frsize > 256 * 1024**2):
        raise PermissionError('Private bounded noexec scratch required')


def checked(result):
    if result < 0:
        raise OSError(c.get_errno(), os.strerror(c.get_errno()))
    return result


def status():
    return dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())


def verify(mask):
    info = status()
    if (int(info['NoNewPrivs']) != 1 or any(int(info[name], 16) != mask
            for name in ('CapBnd', 'CapPrm', 'CapEff')) or int(info['CapInh'], 16)
            or int(info['CapAmb'], 16)):
        raise PermissionError('Unexpected process capabilities')


def current_runtime():
    """Run before Landlock hides procfs from workers."""
    if not Path('/proc/self/exe').samefile('/usr/bin/python3'):
        raise PermissionError('Unexpected Python executable')
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and 'x' in fields[1] and fields[5].startswith('/'):
            if fields[5].endswith(' (deleted)') or os.stat(fields[5]).st_ino != int(fields[4]):
                raise PermissionError('Stale executable mapping')


def restrict(mask):
    # PR_CAPBSET_DROP requires SETPCAP until the final capset. Empty
    # inheritable and ambient sets also prevent an exec from restoring bits.
    for bit in range(int(Path('/proc/sys/kernel/cap_last_cap').read_text()) + 1):
        if not mask & (1 << bit):
            checked(libc.prctl(24, bit, 0, 0, 0))
    header = (c.c_uint * 2)(0x20080522, 0)
    caps = (c.c_uint * 6)(mask, mask, 0, 0, 0, 0)
    checked(libc.capset(header, caps))
    verify(mask)


class PathRule(c.Structure):
    _pack_ = 1
    _fields_ = [('access', c.c_uint64), ('fd', c.c_int32)]


def sandbox(worker, *, transaction=False):
    if transaction:
        if not worker:
            raise PermissionError('No daemon transaction rights')
        verify(PACKAGE)
        verify_filesystem(transaction=True)
    # Landlock ABI 3 includes REFER and TRUNCATE. Fail closed on older hosts.
    if platform.machine() not in ('x86_64', 'aarch64') or checked(libc.syscall(444, 0, 0, 1)) < 3:
        raise PermissionError('Landlock ABI 3 required')
    read = 1 | 4 | 8  # EXECUTE, READ_FILE, READ_DIR
    write = 0x7fff ^ read
    access = c.c_uint64(write | (read if worker else 0))
    rules = checked(libc.syscall(444, c.byref(access), c.sizeof(access), 0))

    def allow(path, rights):
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            checked(libc.syscall(445, rules, 1, c.byref(PathRule(rights, fd)), 0))
        finally:
            os.close(fd)

    try:
        if worker:
            for path in ('/usr', '/etc', '/var/lib/dpkg', '/var/lib/apt', '/sys/devices/system/cpu'):
                allow(path, read)
            for path in ('/dev/urandom', '/dev/random', '/proc/meminfo', '/proc/cpuinfo'):
                allow(path, 4)
            allow(SCRATCH, write | 4 | 8)
            allow('/dev/null', 2 | 4 | (1 << 14))
            if transaction and Path('/usr/local/ianitores-install').is_file():
                # Read-only submounts protect application and trust material.
                # Never grant a parent of the daemon's state or runtime paths.
                replace = sum(1 << bit for bit in (1, 4, 5, 7, 8, 12, 13, 14))
                for path in ('/usr', '/etc', '/var/lib/dpkg', '/var/lib/apt', '/var/lib/ucf',
                             '/var/cache/debconf', '/var/log', '/var/backups', '/var/tmp', '/var/lib/systemd'):
                    if Path(path).resolve(strict=True) != Path(path):
                        raise PermissionError('Unexpected system path')
                    allow(path, read | replace)
            elif transaction:
                # Only normal file replacement and dpkg bookkeeping. No device,
                # socket, FIFO or symlink creation in the payload directories.
                # dpkg's secure cleanup also attempts rmdir on .dpkg-tmp.
                replace = sum(1 << bit for bit in (1, 4, 5, 8, 13, 14))
                for path in TRANSACTION_DIRS:
                    if Path(path).resolve(strict=True) != Path(path):
                        raise PermissionError('Unexpected transaction path')
                    allow(path, replace | (1 << 7) if path == '/var/lib/dpkg' else replace)
                log = Path('/var/log/dpkg.log')
                if log.resolve(strict=True) != log or not log.is_file() or log.stat().st_nlink != 1:
                    raise PermissionError('Unsafe dpkg log')
                allow(log, 2 | 4)
        else:
            for path in ('/run/ianitores', '/var/lib/ianitores-daemon', '/tmp'):
                allow(path, write)
            allow('/dev/null', 2 | (1 << 14))
            allow('/dev/net/tun', 2)
        checked(libc.syscall(446, rules, 0))
    finally:
        os.close(rules)
