import argparse
import asyncio
import fcntl
import logging
import os
from pathlib import Path
import re
import signal
import shutil
import sys

import aiohttp
from aiohttp import web

from .api import application, health_application, tls_context
from .config import Settings
from .network import Network
from .supervisor import Supervisor
from . import updates


async def healthcheck():
    runtime = Path(os.getenv("IANITORES_RUNTIME_DIR", "/run/ianitores"))
    try:
        async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(runtime / "health.sock")),
                                         timeout=aiohttp.ClientTimeout(total=3)) as client:
            async with client.get("http://localhost/health") as response:
                return 0 if response.status == 200 and (await response.json()).get("ready") is True else 1
    except Exception:
        return 1


async def serve(*, preserve_channel=False):
    from .lifecycle import CHANNEL, notify
    managed = CHANNEL in os.environ
    if managed:
        os.set_inheritable(int(os.environ[CHANNEL]), False)
    isolated = Path('/etc/ianitores-isolated').exists()
    if isolated:
        from .isolation import NET_ADMIN, verify
        verify(NET_ADMIN)
    os.umask(0o077)
    from dataclasses import replace
    from .enrollment import provision, confirm
    owner, boot = await provision()
    settings = Settings.environment()
    settings = replace(settings, peer_token=owner['token'], client_id=owner['client_id'],
                       state_token=owner.get('state_token', owner['token']),
                       trust_generation=owner.get('trust_generation', 1))
    if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(p)) for p in (settings.work, settings.runtime)):
        raise ValueError("State and runtime paths must use absolute, simple Unix paths")
    settings.runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(settings.runtime, 0o700)
    # One supervisor per private runtime directory.
    with (settings.runtime / "daemon.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if settings.work.exists():
            shutil.rmtree(settings.work)
        network = Network()
        await network.discover()
        supervisor = Supervisor(settings, network)
        supervisor.boot_id = boot
        from .credentials import Credentials
        credentials = Credentials(owner, supervisor, Path('/var/lib/ianitores-daemon/identity.json'))
        context = credentials.tls()
        await supervisor.restore()
        from .vpn_logs import Journal
        supervisor.logs = Journal(supervisor.store.path.parent, owner, supervisor.store.binding)
        supervisor.logs.retain({} if supervisor.revoked else supervisor.desired)
        supervisor.logs.thread.start()
        if isolated:
            from .launcher import monitor
            engine = updates.UpdateEngine(supervisor.store.path.parent, owner, supervisor.generation)
            stop_refresh = monitor(engine.worker_lost)
        inventory = asyncio.create_task(updates.startup(supervisor, owner))
        api = web.AppRunner(application(supervisor), access_log=None, shutdown_timeout=20,
                            keepalive_timeout=10, max_line_size=4096, max_field_size=4096)
        health = web.AppRunner(health_application(supervisor), access_log=None)
        stopped = asyncio.Event()
        supervisor.replace = asyncio.Event() if managed else None
        for sig in (signal.SIGTERM, signal.SIGINT):
            asyncio.get_running_loop().add_signal_handler(sig, stopped.set)
        waiter = None
        replacement = None
        credential_task = None
        confirmation = asyncio.create_task(confirm(owner, boot))
        try:
            await api.setup()
            await health.setup()
            sock = settings.runtime / "health.sock"
            sock.unlink(missing_ok=True)
            await web.UnixSite(health, str(sock)).start()
            os.chmod(sock, 0o600)
            site = web.TCPSite(api, settings.host, settings.port, ssl_context=context, backlog=64)
            await site.start()
            async def reload_tls(context):
                nonlocal site
                await site.stop()
                site = web.TCPSite(api, settings.host, settings.port, ssl_context=context, backlog=64)
                await site.start()
            credentials.reload = reload_tls
            credential_task = asyncio.create_task(credentials.run())
            supervisor.task = asyncio.create_task(supervisor.run())
            waiter = asyncio.create_task(stopped.wait())
            tasks = [waiter, supervisor.task, credential_task]
            if managed:
                replacement = asyncio.create_task(supervisor.replace.wait())
                tasks.append(replacement)
                notify(b'ready')
            logging.info("daemon ready api_version=2")
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            restart = bool(replacement and replacement.done() and not supervisor.task.done()
                           and not supervisor.closing and not supervisor.revoked)
            if credential_task.done():
                await credential_task
                raise RuntimeError('Credential supervision stopped')
            if supervisor.task.done():
                await supervisor.task
                raise RuntimeError("Supervisor stopped unexpectedly")
        finally:
            supervisor.maintenance_stop = True
            supervisor.closing = True
            if replacement:
                replacement.cancel()
            if isolated and not preserve_channel:
                await asyncio.to_thread(stop_refresh)
            inventory.cancel()
            await asyncio.gather(inventory, return_exceptions=True)
            confirmation.cancel()
            if credential_task:
                credential_task.cancel()
                await asyncio.gather(credential_task, return_exceptions=True)
            await asyncio.gather(confirmation, return_exceptions=True)
            if waiter:
                waiter.cancel()
            await api.cleanup()
            await health.cleanup()
            await supervisor.close()
            sock.unlink(missing_ok=True)
        return 'replace' if restart and not stopped.is_set() and not supervisor.revoked else 'stop'


def main():
    parser = argparse.ArgumentParser(description="Ianitores OpenVPN daemon")
    parser.add_argument("command", choices=("serve", "healthcheck", "reset-unprovisioned",
                                           "inventory", "inventory-refresh", "acknowledge-repair"),
                        nargs="?", default="serve")
    parser.add_argument('--attempt', help='Reviewed package repair attempt UUID')
    parser.add_argument('--cursor', type=int, help='Inventory history sequence to resume after')
    args = parser.parse_args()
    if bool(args.attempt) != (args.command == 'acknowledge-repair'):
        parser.error('acknowledge-repair requires --attempt UUID')
    if args.cursor is not None and (args.command != 'inventory' or args.cursor < 0):
        parser.error('--cursor requires inventory and a nonnegative sequence')
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.command == "healthcheck":
        sys.exit(asyncio.run(healthcheck()))
    try:
        if args.command in ('inventory', 'inventory-refresh', 'acknowledge-repair'):
            import json
            from .enrollment import STATE
            owner = json.loads((STATE / 'identity.json').read_bytes())
            engine = updates.UpdateEngine(STATE, owner, 1)
            if args.command == 'acknowledge-repair':
                from .installation import acknowledge
                acknowledge(engine, args.attempt)
                return
            if args.command == 'inventory-refresh':
                result = engine.scan(refresh=True)
            else:
                result = None
            print(json.dumps(engine.status(args.cursor or 0)))
            sys.exit(0 if result in (None, 'checked') else 1)
        if args.command == 'reset-unprovisioned':
            from .enrollment import reset_unprovisioned
            reset_unprovisioned()
            return
        if asyncio.run(serve()) == 'replace':
            from .lifecycle import notify, RESTART
            notify(b'replace')
            sys.exit(RESTART)
    except updates.Busy:
        logging.error('Package maintenance already in progress')
        sys.exit(1)
    except Exception:
        # Exceptions from crypto/file libraries can include sensitive input.
        if args.command == 'acknowledge-repair':
            logging.error('Recovery review failed; check attempt, package audit and fresh inventory')
        elif args.command in ('inventory', 'inventory-refresh'):
            logging.error('Inventory unavailable; check enrollment, journal integrity and cursor')
        else:
            logging.error("Daemon startup or supervision failed; check configuration, permissions and runtime prerequisites")
        sys.exit(1)


if __name__ == "__main__":
    main()
