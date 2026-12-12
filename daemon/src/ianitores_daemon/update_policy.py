"""Local inventory policy. Scheduling and installation are not enabled."""
from datetime import datetime, timezone
import hashlib

from .state import canonical


POLICY = {'revision': 0, 'mode': 'check', 'max_age_seconds': 21600}


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def fresh(checked_at, at):
    age = datetime.fromisoformat(at) - datetime.fromisoformat(checked_at)
    return 0 <= age.total_seconds() < POLICY['max_age_seconds']
