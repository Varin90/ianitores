"""Wire policy and local wall-clock scheduling; all comparisons are in UTC."""
from datetime import datetime, timedelta, timezone
import hashlib
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .config import fields, integer
from .state import canonical


MODES = ('off', 'check', 'security', 'stable')
LEGACY = {'revision': 0, 'mode': 'check', 'max_age_seconds': 21600}
POLICY = {'revision': 0, 'mode': 'check', 'interval_minutes': 360, 'timezone': 'UTC',
          'weekdays': list(range(7)), 'start': '03:00', 'duration_minutes': 60,
          'jitter_minutes': 10, 'restart': 'required', 'group': '', 'pause': None}


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def utc(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('UTC timestamp required')
    date = datetime.fromisoformat(value)
    if date.utcoffset() != timedelta(0):
        raise ValueError('UTC timestamp required')
    return date


def fresh(checked_at, at, policy=POLICY):
    age = utc(at) - utc(checked_at)
    return 0 <= age.total_seconds() < policy['interval_minutes'] * 60


def validate(policy):
    fields(policy, POLICY, ('windows',))
    if 'windows' in policy:
        windows = policy['windows']
        if not isinstance(windows, list) or not 1 <= len(windows) <= 16 or policy['restart'] != 'always':
            raise ValueError('Full restart acknowledgement and 1–16 windows required')
        occupied, ids = set(), set()
        for item in windows:
            fields(item, ('id', 'start', 'weekdays', 'duration_minutes'))
            ident = item['id']
            if not isinstance(ident, str) or not re.fullmatch('[a-z0-9_-]{1,32}', ident) or ident in ids:
                raise ValueError('Invalid or duplicate window ID')
            ids.add(ident)
            validate({**{k: policy[k] for k in POLICY}, **{k: item[k] for k in item if k != 'id'}})
            h, m = map(int, item['start'].split(':'))
            for day in item['weekdays']:
                start = day * 1440 + h * 60 + m
                minutes = {i % 10080 for i in range(start, start + item['duration_minutes'])}
                if occupied & minutes:
                    raise ValueError('Overlapping maintenance windows')
                occupied.update(minutes)
    integer(policy['revision'], 0, 2**53 - 1)
    integer(policy['interval_minutes'], 15, 1440)
    integer(policy['duration_minutes'], 5, 1440)
    integer(policy['jitter_minutes'], 0, min(60, policy['duration_minutes'] - 1))
    days = policy['weekdays']
    if (not isinstance(days, list) or not 1 <= len(days) <= 7
            or any(type(d) is not int or d not in range(7) for d in days)
            or days != sorted(set(days)) or policy['mode'] not in MODES[1:]
            or policy['restart'] not in ('required', 'always', 'next-window', 'manual')
            or not isinstance(policy['start'], str)
            or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', policy['start'], re.ASCII)
            or not isinstance(policy['group'], str)
            or not re.fullmatch('[a-z0-9_-]{0,48}', policy['group'])
            or not isinstance(policy['timezone'], str) or len(policy['timezone']) > 64):
        raise ValueError('Invalid update policy')
    try:
        ZoneInfo(policy['timezone'])
    except ZoneInfoNotFoundError:
        raise ValueError('Unknown time zone') from None
    if policy['pause'] not in (None, 'indefinite'):
        utc(policy['pause'])


def paused(policy, at):
    pause = policy['pause']
    return pause == 'indefinite' or (pause is not None and utc(pause) > at)


def stagger(node, key, seconds):
    return int(digest([node, key])[:12], 16) % (seconds + 1)


def boundary(wall, zone):
    # fold=0 picks the earlier occurrence. Nonexistent minutes fail the UTC
    # round trip; advance to the first real minute rather than adding an hour.
    for _ in range(1441):
        instant = wall.replace(tzinfo=zone, fold=0).astimezone(timezone.utc)
        if instant.astimezone(zone).replace(tzinfo=None) == wall:
            return instant
        wall += timedelta(minutes=1)
    raise ValueError('Invalid local time')


def window(policy, node, at, last_slot=None):
    """Current or next unconsumed slot, with an exclusive end."""
    windows = policy.get('windows', [None])
    return min((_slot(policy, item, node, at, last_slot) for item in windows), key=lambda s: s[1])


def _slot(policy, item, node, at, last_slot):
    if item:
        policy = {**policy, **item}
    zone = ZoneInfo(policy['timezone'])
    day = at.astimezone(zone).date()
    if last_slot and last_slot.startswith(f"{policy['revision']}:"):
        # A reboot after a backward jump must not reopen any earlier slot.
        day = max(day, datetime.fromisoformat(last_slot.split(':')[1]).date())
    hour, minute = map(int, policy['start'].split(':'))
    for offset in range(-1, 16):
        date = day + timedelta(days=offset)
        slot = f"{policy['revision']}:{date.isoformat()}"
        if item:
            slot += ':' + item['start'].replace(':', '') + ':' + item['id']
        if date.weekday() not in policy['weekdays'] or (last_slot and
                last_slot.startswith(f"{policy['revision']}:") and slot <= last_slot):
            continue
        wall = datetime.combine(date, datetime.min.time()).replace(hour=hour, minute=minute)
        start = boundary(wall, zone)
        end = boundary(wall + timedelta(minutes=policy['duration_minutes']), zone)
        if end <= at or start >= end:
            continue
        limit = min(policy['jitter_minutes'] * 60, int((end - start).total_seconds()) - 1)
        start += timedelta(seconds=stagger(node, slot, limit))
        return slot, start, end
    raise ValueError('No valid maintenance window')


def check_due(policy, node, at, retries):
    if retries:
        return at + timedelta(minutes=5 * 2**(retries - 1))
    interval = policy['interval_minutes'] * 60
    return at + timedelta(seconds=interval - stagger(node, at.isoformat(), min(600, interval // 10)))
