"""Single inherited Unix channel. No filesystem socket or network endpoint."""
import os
import re
import socket
import struct
import time

from .api import strict_json
from .config import fields, instance_id, integer
from .state import canonical
from .update_store import MAX_MANIFEST


def receive(sock, pid, limit):
    data, control, flags, _ = sock.recvmsg(limit, socket.CMSG_SPACE(12), socket.MSG_CMSG_CLOEXEC)
    if not data:
        raise EOFError
    expected = (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack('3i', pid, 0, 0))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or control != [expected]:
        raise PermissionError('Invalid package channel peer')
    return data


class Gate:
    def __init__(self, ceiling):
        self.ceiling = ceiling
        self.owner = None
        self.sequence = self.revision = -1
        self.jobs = {}

    def accept(self, request, action='refresh'):
        fields(request, ('v', 'action', 'owner', 'revision', 'sequence', 'job', 'expires'))
        integer(request['v'], 1, 1)
        integer(request['revision'], 0, 2**53 - 1)
        integer(request['sequence'], 1, 2**53 - 1)
        integer(request['expires'], 1, 2**63 - 1)
        job = instance_id(request['job'])
        now = time.monotonic_ns()
        self.jobs = {k: v for k, v in self.jobs.items() if v > now}
        if (self.ceiling not in ('check', 'security', 'stable') or request['action'] != action
                or not re.fullmatch('[a-f0-9]{64}', request['owner'])
                or self.owner not in (None, request['owner']) or request['revision'] < self.revision
                or request['sequence'] <= self.sequence or job in self.jobs or len(self.jobs) >= 64
                or not now < request['expires'] <= now + 30_000_000_000):
            raise ValueError('Rejected refresh')
        self.owner, self.revision, self.sequence = request['owner'], request['revision'], request['sequence']
        self.jobs[job] = request['expires']


def serve(sock, pid, ceiling):
    from .updates import candidates, installed, ScanError
    gate = Gate(ceiling)
    sock.send(b'ready')
    while True:
        try:
            data = receive(sock, pid, 1024)
        except EOFError:
            return
        try:
            request = strict_json(data)
            gate.accept(request)
        except (ValueError, KeyError, TypeError):
            sock.send(b'rejected')
            continue
        try:
            manifest = candidates(installed())
            reply = canonical({'job': request['job'], 'manifest': manifest})
            if len(reply) > MAX_MANIFEST:
                raise ValueError
        except (ScanError, OSError, ValueError, KeyError, TypeError):
            sock.send(b'failed')
            continue
        sock.settimeout(10)
        for offset in range(0, len(reply), 32768):
            sock.send(reply[offset:offset + 32768])
        sock.send(b'end')
        sock.settimeout(None)


def refresh(store, state):
    from .updates import ScanError
    if 'IANITORES_PACKAGE_FD' not in os.environ:
        raise ScanError('refresh_unavailable')
    job = state['active_job']['id']
    request = {'v': 1, 'action': 'refresh', 'owner': store.binding, 'job': job,
               'revision': state['policy']['revision'], 'sequence': state['sequence'] + 1,
               'expires': time.monotonic_ns() + 30_000_000_000}
    try:
        pid = int(os.environ['IANITORES_PACKAGE_PID'])
        with socket.socket(fileno=os.dup(int(os.environ['IANITORES_PACKAGE_FD']))) as sock:
            deadline = time.monotonic() + 220
            sock.settimeout(5)
            sock.send(canonical(request))
            buf = bytearray()
            while len(buf) <= MAX_MANIFEST:
                sock.settimeout(max(0, deadline - time.monotonic()))
                chunk = receive(sock, pid, 32768)
                if chunk in (b'failed', b'rejected'):
                    raise ScanError('refresh_failed')
                if chunk == b'end':
                    reply = strict_json(buf)
                    if reply['job'] == job:
                        return reply['manifest']
                    break
                buf.extend(chunk)
    except (OSError, EOFError, ValueError, KeyError, TypeError):
        pass
    raise ScanError('worker_unavailable')
