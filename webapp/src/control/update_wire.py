"""Strict, bounded SPOT v1 response validation before database publication."""
from datetime import datetime, timedelta
import json
import re
from uuid import UUID

STAGES = ('queued', 'checking', 'planned', 'downloading', 'ready', 'installing', 'auditing', 'verifying')
RESULTS = set('''changed blocked no-changes plan_changed failed transient cancelled repair-required
verification-failed space_required inventory_stale package_busy integrity_failed unsupported_payload
insufficient_window maintenance_conflict grant_required paused expired disabled outside_window
policy_blocked clock_suspect interrupted overrun retry restart-pending locally-verified'''.split())


def require(condition):
    if not condition:
        raise ValueError('Invalid update protocol')


def decode(raw):
    def unique(items):
        require(len(items) == len(dict(items)))
        return dict(items)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def number(value):
    require(type(value) is int and 0 <= value < 2**53)
    return value


def uid(value):
    require(isinstance(value, str) and len(value) == 36 and str(UUID(value)) == value)
    return value


def stamp(value):
    require(isinstance(value, str) and len(value) <= 40)
    at = datetime.fromisoformat(value)
    require(at.utcoffset() == timedelta(0))
    return at


def checksum(value):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value))


def token(value):
    require(isinstance(value, str) and re.fullmatch('[a-z][a-z0-9_-]{0,47}', value))


def envelope(reply, owner):
    require(isinstance(reply, dict) and set(reply) == {'owner', 'data'})
    require(reply['owner'] == owner and type(reply['owner']['v']) is int
            and type(reply['owner']['generation']) is int and isinstance(reply['data'], dict))
    return reply['data']


def processes(roles):
    require(isinstance(roles, dict) and 'daemon' in roles and len(roles) <= 19)
    for role, pair in roles.items():
        if role not in ('daemon', 'PACKAGE', 'TRANSACTION'):
            uid(role)
        require(isinstance(pair, list) and len(pair) == 2 and number(pair[0]) > 0)
        number(pair[1])


def summary(data):
    if 'inventory' in data:
        inventory = data['inventory']
        require(isinstance(inventory, dict) and set(inventory) == {'total', 'rows'})
        rows = inventory['rows']
        require(isinstance(rows, list) and len(rows) <= 512 and len(rows) <= number(inventory['total']) <= 100000)
        for item in rows:
            require(set(item) == set('name architecture installed candidate origin security_version status'.split()))
            require(re.fullmatch('[a-z0-9][a-z0-9+.-]{0,127}', item['name'])
                    and re.fullmatch('[a-z0-9-]{1,32}', item['architecture']))
            require(item['origin'] in (None, 'Ubuntu') and item['installed'])
            for key in ('installed', 'candidate', 'security_version'):
                if item[key] is not None:
                    require(re.fullmatch('[a-zA-Z0-9.+:~-]{1,256}', item[key]))
            if item['status'] is not None:
                token(item['status'])
    require(set(data) - {'inventory'} == set('capability windows batches lifecycle ceiling revision policy_hash paused slot start end '
                             'cursor stale checked coverage plan eligible blocked pending grant decision active repair '
                             'transaction installed_at debt restart'.split()))
    require(data['capability'] == 'spot_updates_v1' and data['windows'] is True)
    for key in ('batches', 'lifecycle', 'paused', 'stale', 'repair'):
        require(type(data[key]) is bool)
    require(not data['batches'] or data['lifecycle'])
    require(data['ceiling'] in ('off', 'check', 'security', 'stable'))
    number(data['revision'])
    number(data['cursor'])
    checksum(data['policy_hash'])
    require(re.fullmatch(r'[0-9]{1,16}:[0-9]{4}-[0-9]{2}-[0-9]{2}(:[0-9]{4}:[a-z0-9_-]{1,32})?', data['slot'])
            and data['slot'].startswith(str(data['revision']) + ':') and stamp(data['start']) < stamp(data['end']))
    for key in ('checked', 'installed_at'):
        if data[key] is not None:
            stamp(data[key])
    for key in ('active', 'grant', 'debt'):
        if data[key] is not None:
            uid(data[key])
    if data['decision'] is not None:
        token(data['decision'])
    require(isinstance(data['coverage'], dict) and set(data['coverage']) <=
            set('current security stable held phased blocked unsupported unknown'.split()))
    for count in data['coverage'].values():
        require(number(count) <= 100000)
    if data['stale']:
        require(all(data[k] is None for k in ('plan', 'eligible', 'blocked')))
    else:
        checksum(data['plan'])
        require(data['checked'] and number(data['eligible']) <= 100000 and number(data['blocked']) <= 100000)
    pending = data['pending']
    if pending is not None:
        require(set(pending) == {'id', 'action', 'expires'} and pending['action'] in ('check', 'install', 'restart-daemon'))
        uid(pending['id'])
        stamp(pending['expires'])
    tx = data['transaction']
    if tx is not None:
        require(set(tx) == {'job', 'attempt', 'phase', 'outcome', 'commit'} and type(tx['commit']) is bool)
        uid(tx['job'])
        uid(tx['attempt'])
        require(tx['phase'] in STAGES or tx['phase'] in RESULTS)
        if tx['outcome'] is not None:
            require(tx['outcome'] in RESULTS and tx['phase'] not in STAGES)
        if tx['phase'] in STAGES:
            require(tx['commit'] == (STAGES.index(tx['phase']) >= STAGES.index('installing')))
        if tx['outcome'] == 'changed':
            require(tx['commit'] and data['installed_at'] and tx['phase'] in ('restart-pending', 'overrun', 'locally-verified'))
    restart = data['restart']
    if restart is not None:
        require(set(restart) == set('job request phase boot new_boot before after updated_at launch new_launch'.split()))
        require(restart['phase'] in ('restarting', 'locally-verified', 'restart-exceptions',
                                     'preflight-failed', 'restart-verification-failed'))
        for key in ('job', 'request', 'boot'):
            uid(restart[key])
        stamp(restart['updated_at'])
        require(re.fullmatch('[a-f0-9]{32}', restart['launch']))
        if restart['before'] is not None:
            processes(restart['before'])
        if restart['new_boot'] is not None:
            require(uid(restart['new_boot']) != restart['boot'])
            require(re.fullmatch('[a-f0-9]{32}', restart['new_launch']) and restart['new_launch'] != restart['launch'])
            processes(restart['after'])
        else:
            require(restart['after'] is None and restart['new_launch'] is None)
        if restart['phase'] == 'locally-verified':
            require(restart['new_boot'] and restart['before'] and data['debt'] != restart['job'])
            for role in ('daemon', 'PACKAGE', 'TRANSACTION'):
                require(restart['before'][role] != restart['after'][role])
    return data


def delta(rows):
    if isinstance(rows, dict):
        require(set(rows) == {'count', 'digest'})
        number(rows['count'])
        checksum(rows['digest'])
        return
    require(isinstance(rows, list) and len(rows) <= 256)
    for row in rows:
        require(set(row) in ({'architecture', 'version', 'flags'}, {'name', 'architecture', 'version', 'flags'}))
        require(re.fullmatch('[a-z0-9][a-z0-9+.-]{0,127}', row.get('name', 'legacy')))
        require(re.fullmatch('[a-z0-9-]{1,32}', row['architecture']))
        require(re.fullmatch('[a-zA-Z0-9.+:~-]{1,256}', row['version']))
        require(re.fullmatch('[a-zA-Z ]{3}', row['flags']))


def page(data, cursor, high):
    require(set(data) == {'events', 'cursor', 'gap'} and type(data['gap']) is bool)
    rows = data['events']
    require(isinstance(rows, list) and 1 <= len(rows) <= 8)
    required = {'id', 'action', 'sequence', 'started_at', 'finished_at', 'result'}
    allowed = required | {'job', 'request', 'before', 'after', 'plan_digest', 'committed', 'outcome', 'revision', 'slot', 'attempt'}
    for index, event in enumerate(rows):
        require(required <= set(event) <= allowed)
        if 'revision' in event:
            number(event['revision'])
        if event.get('slot') is not None:
            require(re.fullmatch('[a-z0-9:_-]{1,80}', event['slot']))
        seq = number(event['sequence'])
        require(cursor < seq <= high and (seq == cursor + 1 or index == 0 and data['gap']))
        cursor = seq
        if 'attempt' in event:
            if event['action'] == 'restart-daemon':
                require(number(event['attempt']) > 0)
            else:
                uid(event['attempt'])
        for key in ('id', 'job', 'request'):
            if key in event:
                uid(event[key])
        for key in ('action', 'result', 'outcome'):
            if key in event:
                token(event[key])
        for key in ('started_at', 'finished_at'):
            stamp(event[key])
        if 'plan_digest' in event:
            checksum(event['plan_digest'])
        if 'committed' in event:
            require(type(event['committed']) is bool)
            if event.get('outcome') == 'changed':
                require(event['committed'] and event['action'] == 'install')
        for key in ('before', 'after'):
            if event.get(key) is not None:
                delta(event[key])
    require(number(data['cursor']) == cursor)
    return rows
