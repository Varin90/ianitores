"""Separate, owner-bound local maintenance journal. Never writes VPN state."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat

from .api import strict_json
from .config import instance_id, integer
from .state import atomic_write, canonical
from .update_policy import LEGACY, POLICY, digest, validate


MAX_RECORD = 2 * 1024 * 1024
MAX_MANIFEST = 768 * 1024
HISTORY = 64


class Busy(Exception):
    pass


def schedule():
    return {'retries': 0, 'clock_floor': None, 'pending': None,
            'last_decision': None, 'slot_retry': None}


def initial():
    return {'policy': dict(POLICY), 'policy_hash': digest(POLICY), 'sequence': 0,
            'last_slot': None, 'next_check': None, 'next_install': None, 'pause': None,
            'active_job': None, 'installed': None, 'manifest': None, 'manifest_digest': None,
            'restart_debt': None, 'before_boot': None, 'after_boot': None,
            'last_result': None, 'history': [], 'stale': True, 'schedule': schedule(),
            'transaction': None, 'repair_required': False, 'restart': None,
            'receipts': {}, 'grant': None}


def private(path, directory=False):
    info = path.lstat()
    expected = stat.S_IFDIR | 0o700 if directory else stat.S_IFREG | 0o600
    if info.st_mode != expected or info.st_uid != 0 or (not directory and info.st_nlink != 1):
        raise ValueError('Unsafe update storage')


class UpdateStore:
    def __init__(self, root, owner, generation):
        self.root = Path(root)
        self.directory = self.root / 'updates'
        self.path = self.directory / 'journal.json'
        self.marker = self.root / 'updates.initialized'
        self.generation = integer(generation, 1, 2**31 - 1)
        self.binding = self._binding(owner)

    def _binding(self, owner):
        return digest([instance_id(owner['daemon_id']), instance_id(owner['enrollment_id']),
                       owner['client_id'], owner.get('state_token') or owner['token'], self.generation])

    @contextmanager
    def locked(self, *, read_only=False):
        # Lock independently of the replaceable journal inode, including first use.
        private(self.root, True)
        private(self.root / 'identity.json')
        if self._binding(strict_json((self.root / 'identity.json').read_bytes())) != self.binding:
            raise ValueError('Different saved owner')
        fd = os.open(self.root / 'updates.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            private(self.root / 'updates.lock')
            try:
                # Atomic rename permits progress reads during a long transaction.
                if not read_only:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Busy from None
            if os.path.lexists(self.root / 'revoked.json'):
                raise ValueError('Revoked registration')
            if not os.path.lexists(self.directory):
                if read_only:
                    raise Busy
                if os.path.lexists(self.marker):
                    raise ValueError('Missing update journal')
                self.directory.mkdir(mode=0o700)
                self._write(self.marker, b'1\n')
                self.commit(initial())
            private(self.directory, True)
            private(self.marker)
            if self.marker.read_bytes() != b'1\n':
                raise ValueError('Invalid update marker')
            private(self.path)
            with self.path.open('rb') as stream:
                raw = stream.read(MAX_RECORD + 1)
            if len(raw) > MAX_RECORD:
                raise ValueError('Oversized update journal')
            record = strict_json(raw)
            checksum = record.pop('checksum')
            if (set(record) != {'version', 'binding', 'state'} or record['version'] not in (1, 2, 3, 4, 5)
                    or record['binding'] != self.binding or digest(record) != checksum):
                raise ValueError('Invalid update journal')
            if record['version'] == 1:
                state = record['state']
                if state['policy'] != LEGACY or state['policy_hash'] != digest(LEGACY) or 'schedule' in state:
                    raise ValueError('Invalid legacy update journal')
                state.update(policy=dict(POLICY), policy_hash=digest(POLICY), schedule=schedule())
            if record['version'] < 3:
                if {'transaction', 'repair_required'} & record['state'].keys():
                    raise ValueError('Unexpected transaction state')
                record['state'].update(transaction=None, repair_required=False)
            if record['version'] < 4:
                record['state']['restart'] = None
            if record['version'] < 5:
                record['state'].update(receipts={}, grant=None)
            self.validate(record['state'])
            yield record['state']
        finally:
            os.close(fd)

    @staticmethod
    def _write(path, data):
        # Under the exclusive lock a leftover temporary inode is never live.
        path.with_suffix(path.suffix + '.tmp').unlink(missing_ok=True)
        atomic_write(path, data)

    @staticmethod
    def validate(state):
        validate(state['policy'])
        if type(state['repair_required']) is not bool:
            raise ValueError('Invalid recovery flag')
        if (set(state) != set(initial()) or set(state['schedule']) != set(schedule())
                or state['policy_hash'] != digest(state['policy'])):
            raise ValueError('Invalid policy')
        seq = integer(state['sequence'], 0, 2**53 - 1)
        events = state['history']
        if (len(events) != min(seq, HISTORY)
                or any(event['sequence'] != seq - i for i, event in enumerate(reversed(events)))
                or state['last_result'] != (events[-1] if events else None)):
            raise ValueError('Invalid update history')
        manifest = state['manifest']
        if (len(canonical(manifest)) > MAX_MANIFEST or
                state['manifest_digest'] != (digest(manifest) if manifest is not None else None)):
            raise ValueError('Invalid inventory')

    def commit(self, state):
        if os.path.lexists(self.root / 'revoked.json'):
            raise ValueError('Revoked registration')
        self.validate(state)
        record = {'version': 5, 'binding': self.binding, 'state': state}
        data = canonical({**record, 'checksum': digest(record)})
        if len(data) > MAX_RECORD:
            raise ValueError('Oversized update journal')
        self._write(self.path, data)

    @staticmethod
    def events(state, cursor=0, limit=50):
        integer(cursor, 0, state['sequence'])
        integer(limit, 1, HISTORY)
        history = state['history']
        events = [event for event in history if event['sequence'] > cursor][:limit]
        return {'events': events, 'gap': cursor < state['sequence'] - len(history),
                'cursor': events[-1]['sequence'] if events else cursor}
