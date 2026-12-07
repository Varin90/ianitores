"""One atomically replaced, fsynced snapshot; callers serialize writes."""

import json
import os
from pathlib import Path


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


class Store:
    def __init__(self, directory):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)
        self.path = directory / "desired.json"

    def load(self):
        if not self.path.exists():
            return {}
        if self.path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("State snapshot exceeds limit")
        value = json.loads(self.path.read_text())
        if not isinstance(value, dict) or len(value) > 256:
            raise ValueError("Invalid state snapshot")
        return value

    def save(self, value):
        atomic_write(self.path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
