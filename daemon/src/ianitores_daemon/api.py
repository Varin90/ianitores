"""Private mTLS API and root-only Unix readiness socket."""

import asyncio
import json
import ssl
import time
import hmac
import queue

from aiohttp import web

from .config import Conflict, Invalid


def strict_json(value):
    def pairs(items):
        result = {}
        for key, val in items:
            if key in result:
                raise Invalid("Duplicate JSON field")
            result[key] = val
        return result
    def invalid_constant(value):
        raise Invalid("Non-finite JSON number")
    return json.loads(value, object_pairs_hook=pairs, parse_constant=invalid_constant)


def tls_context(settings):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(settings.cert, settings.key)
    ctx.load_verify_locations(cafile=settings.ca)
    return ctx


def application(supervisor):
    active = 0

    @web.middleware
    async def secure(request, handler):
        nonlocal active
        transport = request.transport
        peer = transport.get_extra_info("peercert") if transport else None
        if not peer or ("DNS", supervisor.settings.client_id) not in peer.get("subjectAltName", ()):
            return web.json_response({"error": "Client certificate identity rejected"}, status=403)
        manager = getattr(supervisor, 'credentials', None)
        if manager:
            try:
                if not manager.peer_allowed(transport.get_extra_info('ssl_object').getpeercert(binary_form=True)):
                    raise ValueError()
            except Exception:
                return web.json_response({'error': 'Control certificate revoked or expired'}, status=403)
        authorization = request.headers.get('Authorization', '')
        if supervisor.settings.peer_token and not (manager.token_allowed(authorization) if manager else hmac.compare_digest(
                authorization.encode(), ('Bearer ' + supervisor.settings.peer_token).encode())):
            return web.json_response({'error': 'Peer identity rejected'}, status=403)
        if supervisor.revoked and request.path != '/v2/revoke':
            return web.json_response({'error': 'Owner registration revoked'}, status=403)
        if active >= 32:
            return web.json_response({"error": "Service busy; retry later"}, status=503)
        active += 1
        try:
            async with asyncio.timeout(15):
                return await handler(request)
        except Conflict as exc:
            return web.json_response({"error": str(exc), 'code': 'snapshot_conflict'}, status=409)
        except Invalid as exc:
            return web.json_response({'error': 'Configuration rejected', 'code': exc.code,
                                      'instance_id': exc.instance_id}, status=503 if exc.code == 'storage_unavailable' else 422)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, TypeError, ValueError):
            return web.json_response({"error": "Invalid request or configuration", 'code': 'invalid_configuration'}, status=422)
        except TimeoutError:
            return web.json_response({"error": "Request deadline exceeded; retry idempotently"}, status=504)
        except web.HTTPException:
            raise
        except Exception:
            return web.json_response({"error": "Internal service error"}, status=500)
        finally:
            active -= 1

    app = web.Application(middlewares=[secure], client_max_size=8 * 1024 * 1024)

    async def status(request):
        return web.json_response(supervisor.report())

    async def put(request):
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        body = strict_json(await request.read())
        if len(pending) >= 16:
            return web.json_response({"error": "Acceptance queue full; retry later"}, status=503)
        # Shield atomic acceptance from request deadlines/disconnects. Track it
        # so shutdown waits for any pending acceptance before stopping.
        task = asyncio.create_task(supervisor.accept_snapshot(body))
        pending.add(task)
        def finished(task):
            pending.discard(task)
            if not task.cancelled():
                task.exception()
        task.add_done_callback(finished)
        changed = await asyncio.shield(task)
        return web.json_response(supervisor.report(), status=202 if changed else 200)

    pending = set()

    async def revoke(request):
        body = strict_json(await request.read())
        if not isinstance(body, dict) or set(body) != {'generation'}:
            raise Invalid('Expected revocation generation')
        if len(pending) >= 16:
            raise web.HTTPServiceUnavailable()
        task = asyncio.create_task(supervisor.revoke(body['generation']))
        pending.add(task)
        task.add_done_callback(lambda task: (pending.discard(task), task.exception() if not task.cancelled() else None))
        return web.json_response(await asyncio.shield(task))

    async def shutdown(app):
        if pending:
            await asyncio.gather(*list(pending), return_exceptions=True)

    app.on_shutdown.append(shutdown)
    app.on_cleanup.append(shutdown)
    app.router.add_get("/v2/status", status)
    async def logs(request):
        from .vpn_logs import CURSOR
        journal = supervisor.logs
        ident = request.match_info['ident']
        if not journal:
            raise web.HTTPNotFound()
        def authorized():
            return (not supervisor.revoked and ident in journal.allowed
                    and request.query.get('controller') == supervisor.controller_id
                    and (request.query.get('daemon'), request.query.get('enrollment')) == journal.owner)
        if not authorized():
            raise web.HTTPForbidden()
        direction = request.query.get('direction', 'tail')
        cursor = request.query.get('cursor', '')
        if direction not in ('tail', 'before', 'after') or (
                not CURSOR.fullmatch(cursor) if direction != 'tail' else bool(cursor)):
            raise web.HTTPBadRequest()
        try:
            page = await journal.read(ident, direction, cursor)
        except (queue.Full, TimeoutError):
            raise web.HTTPServiceUnavailable() from None
        if not authorized() or page is None:
            raise web.HTTPForbidden()
        return web.json_response(dict(instance=ident, **page), headers={'Cache-Control': 'no-store'})
    app.router.add_get('/v2/instances/{ident}/logs', logs, allow_head=False)
    app.router.add_put("/v2/snapshot", put)
    app.router.add_put('/v2/revoke', revoke)
    async def credentials(request):
        manager = getattr(supervisor, 'credentials', None)
        if manager is None or request.content_type != 'application/json':
            raise web.HTTPNotFound()
        if len(pending) >= 16:
            raise web.HTTPServiceUnavailable()
        task = asyncio.create_task(manager.accept(strict_json(await request.read())))
        pending.add(task)
        task.add_done_callback(lambda task: (pending.discard(task), task.exception() if not task.cancelled() else None))
        return web.json_response(await asyncio.shield(task))
    app.router.add_put('/v2/credentials', credentials)
    async def token(request):
        manager = getattr(supervisor, 'credentials', None)
        if manager is None:
            raise web.HTTPNotFound()
        if request.method == 'PUT':
            if request.content_type != 'application/json' or len(pending) >= 16:
                raise web.HTTPBadRequest()
            task = asyncio.create_task(manager.accept_token(strict_json(await request.read())))
            pending.add(task)
            task.add_done_callback(lambda task: (pending.discard(task), task.exception() if not task.cancelled() else None))
            await asyncio.shield(task)
        return web.json_response(manager.token_report())
    app.router.add_get('/v2/token', token)
    app.router.add_put('/v2/token', token)
    from .update_api import routes
    routes(app, supervisor, pending)
    return app


def health_application(supervisor):
    app = web.Application()

    async def health(request):
        ready = bool(supervisor.task and not supervisor.task.done() and time.monotonic() - supervisor.last_tick < 120)
        return web.json_response({"ready": ready}, status=200 if ready else 503)

    app.router.add_get("/health", health)
    return app
