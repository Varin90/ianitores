"""Admission and completion rules shared by scheduled and manual maintenance."""
from datetime import timedelta
import os
import time
from uuid import uuid4

from .config import fields, instance_id, integer
from .update_policy import MODES, fresh, paused, utc, window


class Clock:
    """Compare wall time with a monotonic anchor, plus a persisted reboot floor."""
    def __init__(self):
        self.anchor = None

    def suspect(self, at, floor):
        mono = time.monotonic()
        if self.anchor is None:
            self.anchor = at, mono
        wall, start = self.anchor
        return (at.year < 2026 or (floor is not None and at < utc(floor) - timedelta(seconds=60))
                or abs((at - wall).total_seconds() - (mono - start)) > 60)


def ceiling():
    value = os.getenv('IANITORES_UPDATE_CEILING', 'check')
    return value if value in MODES else 'off'


def limit(policy, local):
    return MODES[min(MODES.index(local), MODES.index(policy['mode']))]


def request(state, job, at):
    """Accept only short-lived, explicitly confirmed commands, never shell arguments."""
    fields(job, ('id', 'revision', 'action', 'expires', 'confirmed', 'outside_window'),
           ('plan_digest',) if isinstance(job, dict) and job.get('action') == 'install' else ())
    if job['action'] == 'install':
        from .transactions import preview
        plan = preview(state)
        if (state['repair_required'] or state['stale'] or not plan or job.get('plan_digest') != plan['digest']
                or not fresh(state['manifest']['checked_at'], at.isoformat(), state['policy'])):
            raise ValueError('Install approval requires the current plan digest')
    instance_id(job['id'])
    integer(job['revision'], 0, 2**53 - 1)
    if job['revision'] != state['policy']['revision']:
        raise ValueError('Stale policy')
    if (job['action'] not in ('check', 'install', 'restart-vpn', 'restart-daemon')
            or type(job['confirmed']) is not bool or type(job['outside_window']) is not bool
            or (job['action'] != 'check' and not job['confirmed'])
            or not at < utc(job['expires']) <= at + timedelta(minutes=5)):
        raise ValueError('Invalid or expired maintenance request')
    schedule = state['schedule']
    if schedule['pending'] == job:
        return
    if schedule['pending'] or state['active_job'] or any(e['id'] == job['id'] for e in state['history']):
        raise ValueError('Busy or previously processed')
    schedule['pending'] = dict(job)


def grant_valid(grant, node, job, group, at, generation):
    try:
        return bool(grant and grant['daemon'] == node and grant['job'] == job['id']
                    and grant['revision'] == job['revision'] and grant['group'] == group
                    and grant['generation'] == generation
                    and at < utc(grant['expires']) <= at + timedelta(minutes=2))
    except (ValueError, KeyError, TypeError):
        return False


def plan(state, node, at, local):
    policy, schedule = state['policy'], state['schedule']
    slot, start, end = window(policy, node, at, state['last_slot'])
    pending = schedule['pending']
    if pending:
        return pending, slot, start, end
    debt = state['restart_debt']
    if start > at or policy['mode'] == 'check' or local == 'off' or paused(policy, at):
        return None, slot, start, end
    if debt and policy['restart'] == 'manual':
        return None, slot, start, end
    restart = state.get('restart')
    if debt and restart and restart['job'] == debt['job']:
        # A failed or interrupted verification needs explicit operator action.
        return None, slot, start, end
    action = debt['action'] if debt else 'install'
    job = {'id': str(uuid4()), 'revision': policy['revision'], 'action': action,
           'expires': end.isoformat(), 'outside_window': False, 'slot': slot, 'attempts': 0}
    schedule['pending'] = job
    return job, slot, start, end


def blocked(state, job, node, at, local, start, end, *, suspect, conflict, grant, generation,
            required_bytes, free_bytes, free_inodes):
    """Repeat at the commit boundary; no VPN lock is held during acquisition."""
    policy = state['policy']
    if job['revision'] != policy['revision'] or at >= utc(job['expires']):
        return 'expired'
    if local == 'off':
        return 'disabled'
    if job['action'] == 'check':
        return None
    if suspect:
        return 'clock_suspect'
    if paused(policy, at):
        return 'paused'
    if limit(policy, local) == 'check' or policy['mode'] != limit(policy, local):
        return 'policy_blocked'
    if not job['outside_window'] and not start <= at < end:
        return 'outside_window'
    if conflict:
        return 'maintenance_conflict'
    if policy['group'] and not grant_valid(grant, node, job, policy['group'], at, generation):
        return 'grant_required'
    if job['action'] == 'install':
        if state['repair_required']:
            return 'repair-required'
        manifest = state['manifest']
        if state['stale'] or not manifest or not fresh(manifest['checked_at'], at.isoformat(), policy):
            return 'inventory_stale'
        if required_bytes < 0 or free_bytes < required_bytes + 128 * 1024**2 or free_inodes < 1024:
            return 'space_required'
    return None


def complete(state, job, result, at, end, restart=None):
    """Record an executor result. Installation and restart executors ship separately."""
    schedule, policy = state['schedule'], state['policy']
    if result in ('transient', 'plan_changed', 'package_busy') and 'slot' in job and job['attempts'] < 3:
        retry = at + timedelta(minutes=5 * 2**job['attempts'])
        if retry + timedelta(minutes=2) < end:
            job['attempts'] += 1
            schedule['slot_retry'] = retry.isoformat()
            return 'retry'
    schedule.update(pending=None, slot_retry=None)
    if 'slot' in job:
        state['last_slot'] = job['slot']
    if result == 'changed':
        if policy['restart'] == 'always':
            restart = 'restart-daemon'
        if restart:
            existing = state['restart_debt']
            if not existing or existing['action'] != 'restart-daemon':
                state['restart_debt'] = {'action': restart, 'job': job['id']}
    if result == 'verified' and state['restart_debt'] and (
            job['action'] == 'restart-daemon' or state['restart_debt']['action'] == job['action']):
        state['restart_debt'] = None
    if at >= end and not job['outside_window']:
        return 'overrun'
    if (result in ('changed', 'no-changes') and state['restart_debt']
            and policy['restart'] in ('always', 'required')):
        return 'restart-pending'
    return result
