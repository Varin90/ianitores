"""Private atomic writes and a single, complete durable snapshot generation."""

import os
from pathlib import Path
import hashlib
import hmac
import json
import stat


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    temp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


class SnapshotStore:
    def __init__(self, path, binding):
        self.path = Path(path)
        self.binding = hashlib.sha256(binding.encode()).hexdigest()
        self.marker = self.path.parent / (self.path.name + '.initialized')

    def load(self):
        from .api import strict_json
        if not self.path.exists():
            if self.marker.exists():
                raise ValueError('Missing committed snapshot; recovery required')
            return None
        if self.path.is_symlink() or self.path.stat().st_mode & 0o077:
            raise ValueError('Unsafe snapshot directory')
        target = self.path / 'snapshot.json'
        if not target.exists():
            # An interrupted first commit is not a fresh empty daemon.
            raise ValueError('Incomplete durable snapshot; recovery required')
        if target.is_symlink() or not stat.S_ISREG(target.stat().st_mode) or target.stat().st_mode & 0o077:
            raise ValueError('Unsafe snapshot file')
        with target.open('rb') as stream:
            raw = stream.read(8 * 1024 * 1024 + 4097)
        if len(raw) > 8 * 1024 * 1024 + 4096:
            raise ValueError('Oversized durable snapshot')
        record = strict_json(raw)
        if (set(record) != {'version', 'binding', 'snapshot', 'digest'} or record['version'] != 1 or
                not hmac.compare_digest(record['binding'], self.binding) or
                not hmac.compare_digest(record['digest'], hashlib.sha256(canonical(record['snapshot'])).hexdigest())):
            raise ValueError('Invalid durable snapshot; recovery required')
        return record['snapshot']

    def commit(self, snapshot):
        # All supplied files and history are one atomic generation, with no older
        # generation fallback that could undo a revocation after corruption.
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.path, 0o700)
        if not self.marker.exists():
            atomic_write(self.marker, b'1\n')
        parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        record = {'version': 1, 'binding': self.binding, 'snapshot': snapshot,
                  'digest': hashlib.sha256(canonical(snapshot)).hexdigest()}
        atomic_write(self.path / 'snapshot.json', canonical(record))
