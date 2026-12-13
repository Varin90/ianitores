"""Local lifecycle owner. Only the direct daemon child's clean exit can request replacement."""
import os
import signal
import socket
import sys
import time

from . import isolation as iso
from .package_channel import receive


STOP = {signal.SIGTERM, signal.SIGINT}
RESTART = 75
CHANNEL = 'IANITORES_LIFECYCLE_FD'


def notify(message):
    with socket.socket(fileno=os.dup(int(os.environ[CHANNEL]))) as sock:
        sock.send(message)


def supervise():
    iso.verify(iso.NET_ADMIN | iso.PACKAGE | iso.SETPCAP)
    iso.verify_filesystem()
    iso.current_runtime()
    os.environ['IANITORES_LAUNCH_ID'] = os.urandom(16).hex()
    iso.checked(iso.libc.prctl(36, 1, 0, 0, 0))  # PR_SET_CHILD_SUBREAPER
    iso.checked(iso.libc.prctl(4, 0, 0, 0, 0))
    stopping = False
    child = None

    def stop(*_):
        nonlocal stopping
        stopping = True
        if child:
            try:
                os.kill(child, signal.SIGTERM)
            except ProcessLookupError:
                pass

    for sig in STOP:
        signal.signal(sig, stop)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP)
    attempt = int(os.getenv('IANITORES_LAUNCH_ATTEMPT', '0'))
    if attempt > 1:
        time.sleep(1)
    if stopping:
        return 0
    parent, endpoint = socket.socketpair(type=socket.SOCK_SEQPACKET)
    parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    signal.pthread_sigmask(signal.SIG_BLOCK, STOP)
    child = os.fork()
    if not child:
        parent.close()
        for sig in STOP:
            signal.signal(sig, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP)
        from .launcher import launch
        channel = launch()
        endpoint.set_inheritable(True)
        os.environ[CHANNEL] = str(endpoint.fileno())
        os.execv('/usr/local/bin/ianitores-daemon', ['ianitores-daemon', 'serve'])
    endpoint.close()
    signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP)
    if stopping:
        stop()
    pid, status = os.waitpid(child, 0)
    child = None
    # Wait for orphaned workers as well. Never signal an active dpkg process.
    while True:
        try:
            os.wait()
        except ChildProcessError:
            break
    messages = []
    parent.setblocking(False)
    try:
        for _ in range(3):
            messages.append(receive(parent, pid, 32))
    except (EOFError, BlockingIOError):
        pass
    parent.close()
    code = os.waitstatus_to_exitcode(status)
    if stopping:
        return 0 if code in (0, RESTART, -signal.SIGTERM) else 1
    if code == RESTART and messages == [b'ready', b'replace']:
        attempt = 1
    elif code and not messages and 0 < attempt < 3:
        print(f'Maintenance launch attempt {attempt} failed; retrying', file=sys.stderr, flush=True)
        attempt += 1
    else:
        if code and attempt and not messages:
            print('Maintenance launch failed; retries exhausted', file=sys.stderr, flush=True)
        return 0 if code == 0 else 1
    # Refresh the privileged launcher's interpreter and libraries too.
    signal.pthread_sigmask(signal.SIG_BLOCK, STOP)
    if stopping or signal.sigpending() & STOP:
        return 0
    os.environ['IANITORES_LAUNCH_ATTEMPT'] = str(attempt)
    os.execv(iso.BOOTSTRAP, [iso.BOOTSTRAP, '-P', '-m', 'ianitores_daemon.lifecycle'])


if __name__ == '__main__':
    if sys.argv[1:] in ([], ['serve']):
        sys.exit(supervise())
    os.execv(iso.BOOTSTRAP, [iso.BOOTSTRAP, '-P', '-m', 'ianitores_daemon.launcher', *sys.argv[1:]])
