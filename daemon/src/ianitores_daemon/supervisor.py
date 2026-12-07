"""Durable acceptance and bounded foreground process supervision."""

import asyncio
import copy
import logging
import os
import signal
import shutil
import time
from datetime import datetime, timezone

from . import pki
from .config import Conflict, Invalid, instance_id, interface, ipv4_network, validate
from .openvpn import render
from .state import Store

LOG = logging.getLogger(__name__)


class Instance:
    def __init__(self):
        self.process = None
        self.reader = None
        self.ready = asyncio.Event()
        self.revision = None
        self.applied = None
        self.observed = "stopped"
        self.error = None
        self.failures = 0
        self.retry_at = 0
        self.started = 0
        self.signature = None
        self.observed_at = None


class Supervisor:
    def __init__(self, settings, network):
        self.settings = settings
        self.network = network
        self.store = Store(settings.state)
        self.desired = self.store.load()
        self.instances = {}
        self.lock = asyncio.Lock()
        self.task = None
        self.closing = False
        self.last_tick = time.monotonic()
        for ident, body in self.desired.items():
            instance_id(ident)
            validate(body, settings.ports)
        if sum(v["desired_state"] != "deleted" for v in self.desired.values()) > 16:
            raise Invalid("Too many persisted instances")
        # Structural/reservation corruption prevents serving; expired PKI instead
        # leaves that individual instance failed so a controller can renew it.
        for ident, body in self.desired.items():
            self.reservations(ident, body)

    def reservations(self, ident, body):
        if body["desired_state"] == "deleted":
            return
        config = body["config"]
        self.network.validate(config)
        for other, value in self.desired.items():
            if other == ident or value["desired_state"] == "deleted":
                continue
            c = value["config"]
            if config["port"] == c["port"] or interface(other) == interface(ident) or ipv4_network(config["subnet"]).overlaps(ipv4_network(c["subnet"])):
                raise Conflict("Port, interface or subnet already reserved")
            if any(ipv4_network(n).overlaps(ipv4_network(c["subnet"])) for n in config["allowed_destinations"]) or any(ipv4_network(n).overlaps(ipv4_network(config["subnet"])) for n in c["allowed_destinations"]):
                raise Conflict("Destinations overlap another VPN instance")

    async def accept(self, ident, body):
        instance_id(ident)
        validate(body, self.settings.ports)
        async with self.lock:
            old = self.desired.get(ident)
            if old:
                if body == old:
                    return False
                if old["desired_state"] == "deleted" or body["revision"] <= old["revision"]:
                    raise Conflict("Stale revision, changed retry or retired instance")
            elif len(self.desired) >= 256:
                raise Conflict("Snapshot capacity reached; tombstones must be retained")
            if body["desired_state"] != "deleted":
                active = sum(v["desired_state"] != "deleted" for k, v in self.desired.items() if k != ident)
                if active >= 16:
                    raise Conflict("At most 16 non-deleted instances are supported")
                pki.check(body["config"]["pki"], old["config"]["pki"] if old else None)
            self.reservations(ident, body)
            updated = {**self.desired, ident: copy.deepcopy(body)}
            # The API shields acceptance and drains it before shutdown.
            try:
                await asyncio.to_thread(self.store.save, updated)
            except OSError:
                # Rename may have succeeded before a directory fsync failed.
                # Exit and reload rather than continue with ambiguous state.
                self.closing = True
                raise
            self.desired = updated
            LOG.info("accepted instance=%s revision=%s", ident, body["revision"])
            return True

    def status(self, ident):
        if ident not in self.desired:
            return None
        body = self.desired[ident]
        item = self.instances.get(ident)
        if item is None:
            item = Instance()
            item.observed = "unknown"
        return {"id": ident, "desired_state": body["desired_state"], "observed_state": item.observed,
                "accepted_revision": body["revision"], "applied_revision": item.applied,
                "error": item.error, "restart_attempts": item.failures,
                "observed_at": item.observed_at}

    async def drain(self, proc, ready):
        tail = b""
        while chunk := await proc.stdout.read(4096):
            tail = (tail + chunk)[-8192:]
            if b"Initialization Sequence Completed" in tail:
                ready.set()
            # Never forward OpenVPN output: peer identities and untrusted text
            # would otherwise enter service logs. Memory remains bounded.

    async def stop(self, ident, item):
        proc = item.process
        if proc:
            item.observed = "stopping"
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), 5)
                except asyncio.TimeoutError:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    await proc.wait()
            if item.reader:
                await item.reader
            item.process = None
        await self.network.remove(ident)
        (self.settings.runtime / (ident + ".sock")).unlink(missing_ok=True)
        item.observed = "stopped"

    async def fail(self, ident, item, message):
        await self.stop(ident, item)
        item.failures += 1
        item.retry_at = time.monotonic() + min(60, 2 ** min(item.failures, 6))
        item.observed = "failed"
        item.error = message
        LOG.warning("instance=%s revision=%s event=%s", ident, item.revision, message)

    async def reconcile(self, ident, body):
        item = self.instances.setdefault(ident, Instance())
        item.observed_at = datetime.now(timezone.utc).isoformat()
        revision = body["revision"]
        if item.revision != revision:
            signature = (body.get("config"), body.get("restart_id"), body["desired_state"])
            if item.signature != signature:
                await self.stop(ident, item)
            item.signature = signature
            item.revision = revision
            item.retry_at = 0
            item.failures = 0
            item.error = None
        if body["desired_state"] != "running":
            await self.stop(ident, item)
            if body["desired_state"] == "deleted":
                directory = self.settings.state / ident
                if directory.exists():
                    shutil.rmtree(directory)
            item.applied = revision
            return
        try:
            pki.check(body["config"]["pki"])
        except Invalid:
            if item.observed != "failed" or item.process:
                await self.fail(ident, item, "Trust material invalid or expired")
            return
        if item.process:
            if item.process.returncode is not None or (item.reader.done() and item.reader.exception()):
                await self.fail(ident, item, "OpenVPN exited unexpectedly")
            elif item.ready.is_set():
                item.observed = "running"
                item.applied = revision
                item.error = None
                if time.monotonic() - item.started > 60:
                    item.failures = 0
            elif time.monotonic() - item.started > 20:
                await self.fail(ident, item, "OpenVPN initialization timed out")
            return
        if time.monotonic() < item.retry_at:
            return
        try:
            await self.network.install(ident, body["config"])
            path = render(ident, body["config"], self.settings.state / ident, self.settings.runtime)
            item.ready = asyncio.Event()
            item.process = await asyncio.create_subprocess_exec(
                "/usr/sbin/openvpn", "--config", str(path), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, start_new_session=True)
            item.reader = asyncio.create_task(self.drain(item.process, item.ready))
            item.started = time.monotonic()
            item.observed = "starting"
        except Exception:
            await self.fail(ident, item, "OpenVPN launch or firewall setup failed")

    async def run(self):
        try:
            while not self.closing:
                for ident, body in list(self.desired.items()):
                    await self.reconcile(ident, body)
                self.last_tick = time.monotonic()
                await asyncio.sleep(0.5)
        finally:
            await asyncio.gather(*(self.stop(ident, item) for ident, item in self.instances.items()))

    async def close(self):
        self.closing = True
        if self.task:
            await self.task
