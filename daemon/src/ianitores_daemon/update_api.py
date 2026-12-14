"""Private SPOT v1. The ordinary VPN status and snapshot schemas stay independent."""
import asyncio
import re

from aiohttp import web

from . import installation, maintenance, transactions
from .api import strict_json
from .config import fields, instance_id, integer
from .state import canonical
from .update_policy import digest, fresh, now, paused, utc, window
from .update_store import Busy


def binding(supervisor, engine):
    return dict(v=1, daemon=engine.node, enrollment=engine.enrollment,
                generation=supervisor.generation, boot=supervisor.boot_id,
                controller=supervisor.controller_id)


def summary(supervisor, engine, state):
    at = utc(now())
    policy = state['policy']
    slot, start, end = window(policy, engine.node, at, state['last_slot'])
    manifest = state['manifest'] or {}
    stale = bool(state['active_job'] or state['stale'] or not manifest
                 or not fresh(manifest['checked_at'], at.isoformat(), policy))
    plan = None if stale else transactions.preview(state)
    tx = state['transaction'] or {}
    restart = state['restart']
    pending = state['schedule']['pending']
    lifecycle = getattr(supervisor, 'replace', None) is not None
    available = lifecycle and installation.available()
    return dict(capability='spot_updates_v1', windows=True, batches=available, lifecycle=lifecycle,
                ceiling=engine.local, revision=policy['revision'], policy_hash=state['policy_hash'],
                paused=paused(policy, at), slot=slot, start=start.isoformat(), end=end.isoformat(),
                cursor=state['sequence'], stale=stale, checked=manifest.get('checked_at'),
                coverage=manifest.get('coverage', {}), plan=plan['digest'] if plan else None,
                eligible=len(plan['batch']) if plan else None, blocked=len(plan['blocked']) if plan else None,
                pending={k: pending[k] for k in ('id', 'action', 'expires')} if pending else None,
                grant=(state['grant'] or {}).get('job'), decision=state['schedule']['last_decision'],
                active=(state['active_job'] or {}).get('id'), repair=state['repair_required'],
                transaction={k: tx.get(k) for k in ('job', 'attempt', 'phase', 'outcome', 'commit')} if tx.get('job') else None,
                installed_at=next((e['finished_at'] for e in reversed(state['history'])
                                   if e.get('outcome') == 'changed'), None)
                    if tx.get('outcome') != 'changed' else tx['transitions'][-1][1],
                debt=(state['restart_debt'] or {}).get('job'),
                restart={k: restart.get(k) for k in ('job', 'request', 'phase', 'boot', 'new_boot',
                         'before', 'after', 'updated_at', 'launch', 'new_launch')} if restart else None)


def inventory(state):
    rows = (state['manifest'] or state['installed'] or {}).get('packages', [])
    details = []
    remaining = 96000
    for package in sorted(rows, key=lambda p: (not p.get('security_version'), p.get('status') == 'current')):
        item = {key: package.get(key) for key in
                ('name', 'architecture', 'installed', 'candidate', 'origin', 'security_version', 'status')}
        size = len(canonical(item)) + 1
        if size > remaining or len(details) >= 512:
            break
        details.append(item)
        remaining -= size
    return {'total': len(rows), 'rows': details}


def events(engine, state, cursor, detailed=False):
    page = engine.store.events(state, cursor, limit=8)
    extra = ('revision', 'slot', 'attempt') if detailed else ()
    page['events'] = [{k: e[k] for k in ('id', 'job', 'request', 'sequence', 'action', 'started_at',
                      'finished_at', 'result', 'before', 'after', 'plan_digest', 'committed', 'outcome', *extra)
                      if k in e} for e in page['events']]
    return page


def command(engine, ident, payload, cursor, lifecycle):
    at = utc(now())
    with engine.store.locked() as state:
        policy = state['policy']
        if payload.get('action') == 'grant':
            fields(payload, ('action', 'grant'))
            grant = payload['grant']
            fields(grant, ('daemon', 'generation', 'revision', 'group', 'job', 'expires'))
            integer(grant['generation'], 1, 2**31 - 1)
            integer(grant['revision'], 1, 2**53 - 1)
            if state['grant'] == grant and grant['job'] == ident and utc(grant['expires']) > at:
                return {'id': ident, 'digest': digest(payload)}
            job = state['schedule']['pending']
            if (not lifecycle or not job or job['id'] != ident or job['action'] == 'check'
                    or not policy['group'] or cursor != state['sequence'] or paused(policy, at)
                    or not maintenance.grant_valid(grant, engine.node, job, policy['group'], at,
                                                   engine.store.generation)):
                raise ValueError
            if state['grant'] and state['grant']['job'] == ident and state['grant'] != grant:
                raise ValueError
            state['grant'] = grant
        else:
            if (payload.get('id') != ident or payload.get('action') not in ('check', 'install', 'restart-daemon')
                    or utc(payload['expires']) <= at):
                raise ValueError
            receipts = state['receipts']
            if ident in receipts:
                if receipts[ident]['digest'] != digest(payload):
                    raise ValueError
                return {'id': ident, 'digest': digest(payload)}
            if cursor != state['sequence'] or engine.local == 'off':
                raise ValueError
            if payload['action'] != 'check':
                if (not lifecycle or not installation.available() or state['repair_required']
                        or paused(policy, at) or policy['restart'] not in ('required', 'always')
                        or maintenance.limit(policy, engine.local) != policy['mode'] or policy['mode'] == 'check'
                        or bool(state['restart_debt']) != (payload['action'] == 'restart-daemon')):
                    raise ValueError
            maintenance.request(state, payload, at)
            if len(receipts) >= 128:
                oldest = min(receipts, key=lambda k: utc(receipts[k]['expires']))
                if utc(receipts[oldest]['expires']) > at:
                    raise Busy
                del receipts[oldest]
            state['receipts'][ident] = dict(digest=digest(payload), expires=payload['expires'])
        engine.store.commit(state)
        return {'id': ident, 'digest': digest(payload)}


def routes(app, supervisor, pending):
    async def handle(request):
        engine = getattr(supervisor, 'updates', None)
        if not engine or not supervisor.controller_id or supervisor.closing or supervisor.revoked:
            return web.json_response({'code': 'updates_unavailable'}, status=503)
        owner = binding(supervisor, engine)
        try:
            if request.method == 'GET':
                detailed = request.headers.get('X-Spot-Details') == '1'
                def read():
                    with engine.store.locked(read_only=True) as state:
                        if request.path.endswith('/events'):
                            return events(engine, state, cursor, detailed)
                        data = summary(supervisor, engine, state)
                        if detailed:
                            data['inventory'] = inventory(state)
                        return data
                cursor = 0
                if request.path.endswith('/events'):
                    if (list(request.query) != ['cursor'] or not re.fullmatch('[0-9]{1,16}', request.query['cursor'])):
                        raise ValueError
                    cursor = int(request.query['cursor'])
                elif request.query:
                    raise ValueError
                data = await asyncio.to_thread(read)
            else:
                if (request.content_type != 'application/json' or request.query or request.content_length is None
                        or request.content_length > 16384 or request.headers.get('Content-Encoding')):
                    raise ValueError
                body = strict_json(await request.read())
                fields(body, ('owner', 'cursor', 'payload'))
                cursor = integer(body['cursor'], 0, 2**53 - 1)
                if canonical(body['owner']) != canonical(owner) or supervisor.revoked or supervisor.closing:
                    raise ValueError
                payload = body['payload']
                if not isinstance(payload, dict):
                    raise ValueError
                if len(pending) >= 16:
                    raise Busy
                lifecycle = getattr(supervisor, 'replace', None) is not None
                if 'ident' not in request.match_info:
                    if payload.get('mode') != 'check' and not (lifecycle and installation.available()):
                        raise ValueError
                    work = asyncio.to_thread(engine.accept_policy, payload, cursor=cursor)
                else:
                    ident = instance_id(request.match_info['ident'])
                    work = asyncio.to_thread(command, engine, ident, payload, cursor, lifecycle)
                task = asyncio.create_task(work)
                pending.add(task)
                def done(task):
                    pending.discard(task)
                    if not task.cancelled() and task.exception() is None:
                        engine.wake.set()
                task.add_done_callback(done)
                data = await asyncio.shield(task)
            raw = canonical({'owner': owner, 'data': data})
            if len(raw) > 192 * 1024:
                raise Busy
            return web.Response(body=raw, content_type='application/json', headers={'Cache-Control': 'no-store'})
        except Busy:
            return web.json_response({'code': 'updates_busy'}, status=503)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return web.json_response({'code': 'updates_rejected'}, status=422)

    app.router.add_get('/v2/updates', handle, allow_head=False)
    app.router.add_get('/v2/updates/events', handle, allow_head=False)
    app.router.add_put('/v2/updates/policy', handle)
    app.router.add_put('/v2/updates/jobs/{ident}', handle)
