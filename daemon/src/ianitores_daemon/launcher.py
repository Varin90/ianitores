"""Qualification-only split before enrollment, networking or API startup."""
import fcntl
import os
from pathlib import Path
import signal
import socket
import sys
import threading

from . import isolation as iso


def monitor(on_loss):
    """Keep the group leader pinned until all refresh subprocesses are stopped."""
    iso.verify(iso.NET_ADMIN)
    pid = int(os.environ['IANITORES_PACKAGE_PID'])
    fd = int(os.environ['IANITORES_PACKAGE_FD'])
    os.set_inheritable(fd, False)
    if 'IANITORES_TRANSACTION_FD' in os.environ:
        os.set_inheritable(int(os.environ['IANITORES_TRANSACTION_FD']), False)
        transaction_pid = int(os.environ['IANITORES_TRANSACTION_PID'])
        # Never kill a transaction group. The private channel closes on
        # parent exit; the worker exits on EOF after any in-flight commit.
        threading.Thread(target=os.waitpid, args=(transaction_pid, 0), daemon=True).start()
    stopping = threading.Event()
    try:
        handle = os.pidfd_open(pid)
    except ProcessLookupError:
        on_loss()
        return lambda: None

    def reap():
        try:
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            on_loss()
            return
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        if not stopping.is_set():
            on_loss()

    thread = threading.Thread(target=reap, daemon=True)
    thread.start()

    def stop():
        stopping.set()
        try:
            # Only C.1 read-only acquisition may be interrupted this way.
            signal.pidfd_send_signal(handle, signal.SIGTERM)
        except ProcessLookupError:
            pass
        finally:
            os.close(handle)
        thread.join(timeout=1)
    return stop


def worker(fd, parent, transaction=False):
    iso.verify(iso.PACKAGE)
    if Path('/usr/local/ianitores-lifecycle').is_file():
        iso.current_runtime()
    if not transaction:
        iso.checked(iso.libc.prctl(1, signal.SIGTERM, 0, 0, 0))  # PR_SET_PDEATHSIG
    iso.checked(iso.libc.prctl(4, 0, 0, 0, 0))  # PR_SET_DUMPABLE
    if os.getppid() != parent:
        raise SystemExit(1)
    sock = socket.socket(fileno=fd)
    sock.set_inheritable(False)
    iso.sandbox(True, transaction=transaction)
    for path in ('/dev/net/tun', '/var/lib/ianitores-daemon', '/run/ianitores'):
        try:
            os.close(os.open(path, os.O_RDONLY))
        except PermissionError:
            continue
        raise PermissionError('Missing worker boundary')
    if transaction:
        from .transactions import serve
    else:
        tmp = Path(iso.SCRATCH) / 'tmp'
        tmp.mkdir(exist_ok=True)
        if tmp.is_symlink() or tmp.stat().st_uid != 0:
            raise PermissionError('Unsafe temporary directory')
        tmp.chmod(0o1777)
        from .package_channel import serve
    serve(sock, parent, os.environ['IANITORES_UPDATE_CEILING'])


def launch():
    iso.verify(iso.PACKAGE | iso.SETPCAP | iso.NET_ADMIN)
    for fd in os.listdir('/proc/self/fd'):
        if int(fd) > 2:
            try:
                os.set_inheritable(int(fd), False)
            except OSError:
                if os.path.exists('/proc/self/fd/' + fd):
                    raise
    iso.verify_filesystem()
    guard = os.open('/run/ianitores/launcher.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.set_inheritable(guard, True)
    client, pid = spawn(False)
    transaction = None
    if (Path('/usr/local/ianitores-install').is_file()
            and os.getenv('IANITORES_UPDATE_CEILING') in ('security', 'stable')):
        transaction = spawn(True)
    iso.restrict(iso.NET_ADMIN)
    iso.sandbox(False)
    ready(client, pid, 'PACKAGE')
    if transaction:
        channel, child = transaction
        ready(channel, child, 'TRANSACTION')
        channel.detach()
    return client


def spawn(transaction):
    client, server = socket.socketpair(type=socket.SOCK_SEQPACKET)
    for sock in (client, server):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    parent = os.getpid()
    pid = os.fork()
    if pid == 0:
        client.close()
        # No launcher lock or sibling endpoint reaches the exec'd worker.
        for fd in os.listdir('/proc/self/fd'):
            if int(fd) > 2 and int(fd) != server.fileno():
                try:
                    os.close(int(fd))
                except OSError:
                    pass
        os.setsid()
        iso.restrict(iso.PACKAGE)
        server.set_inheritable(True)
        interpreter = iso.BOOTSTRAP if Path('/usr/local/ianitores-writable').is_file() else '/usr/bin/python3'
        role = 'transaction' if transaction else 'worker'
        os.execve(interpreter, [interpreter, '-P', '-m', 'ianitores_daemon.launcher', role,
                                      str(server.fileno()), str(parent)], {
            'PYTHONPATH': '/usr/local/lib/ianitores', 'PYTHONDONTWRITEBYTECODE': '1',
            ('IANITORES_TRANSACTION_CHILD' if transaction else 'IANITORES_REFRESH_CHILD'): '1',
            'IANITORES_UPDATE_CEILING': os.getenv('IANITORES_UPDATE_CEILING', 'check')})
    server.close()
    return client, pid


def ready(client, pid, role):
    from .package_channel import receive
    client.settimeout(15)
    if receive(client, pid, 32) != b'ready':
        raise PermissionError('Worker not isolated')
    client.settimeout(None)
    client.set_inheritable(True)
    os.environ[f'IANITORES_{role}_FD'] = str(client.fileno())
    os.environ[f'IANITORES_{role}_PID'] = str(pid)


if __name__ == '__main__':
    if sys.argv[1:2] in (['worker'], ['transaction']):
        worker(int(sys.argv[2]), int(sys.argv[3]), sys.argv[1] == 'transaction')
    elif sys.argv[1:] in ([], ['serve']):
        channel = launch()
        os.execv('/usr/local/bin/ianitores-daemon', ['ianitores-daemon', 'serve'])
    elif sys.argv[1:] in (['healthcheck'], ['inventory']):
        iso.restrict(0)
        os.execv('/usr/local/bin/ianitores-daemon', ['ianitores-daemon', sys.argv[1]])
    else:
        raise SystemExit(2)
