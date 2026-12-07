"""Session-scoped acceptance and bounded foreground process supervision."""

import asyncio
import hashlib
import json
import logging
import os
import signal
import shutil
import time
from datetime import datetime, timezone
from uuid import uuid4

from . import pki
from .bundles import unpack
from .config import Conflict, Invalid, fields, instance_id, integer, interface, ipv4_network
from .openvpn import materialize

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
        self.boot_id = str(uuid4())
        self.sequence = 0
        self.controller_id = None
        self.snapshot_hash = None
        self.desired = {}
        self.files = {}
        self.instances = {}
        self.lock = asyncio.Lock()
        self.task = None
        self.closing = False
        self.last_tick = time.monotonic()

    def reservations(self, ident, body, desired):
        if body["desired_state"] == "deleted":
            return
        config = body["config"]
        self.network.validate(config)
        for other, value in desired.items():
            if other == ident or value["desired_state"] == "deleted":
                continue
            c = value["config"]
            if config["port"] == c["port"] or interface(other) == interface(ident) or ipv4_network(config["subnet"]).overlaps(ipv4_network(c["subnet"])):
                raise Conflict("Port, interface or subnet already reserved")
            if any(ipv4_network(n).overlaps(ipv4_network(c["subnet"])) for n in config["allowed_destinations"]) or any(ipv4_network(n).overlaps(ipv4_network(config["subnet"])) for n in c["allowed_destinations"]):
                raise Conflict("Destinations overlap another VPN instance")

    def report(self):
        return {"api_version": 2, "boot_id": self.boot_id, "sequence": self.sequence,
                "controller_id": self.controller_id,
                "instances": [self.status(i) for i in self.desired]}

    async def accept_snapshot(self, snapshot):
        fields(snapshot, ("boot_id", "controller_id", "sequence", "instances"))
        instance_id(snapshot["controller_id"])
        integer(snapshot["sequence"], 1, 2**53 - 1)
        if not isinstance(snapshot["instances"], list) or len(snapshot["instances"]) > 256:
            raise Invalid("Snapshot capacity exceeded")
        digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        async with self.lock:
            if snapshot["boot_id"] != self.boot_id:
                raise Conflict("Stale daemon session; rediscover status")
            if self.controller_id not in (None, snapshot["controller_id"]):
                raise Conflict("Controller identity changed")
            if snapshot["sequence"] == self.sequence and digest == self.snapshot_hash:
                return False
            if snapshot["sequence"] <= self.sequence:
                raise Conflict("Stale or changed snapshot retry")
            desired, files = {}, {}
            for bundle in snapshot["instances"]:
                ident, body = unpack(bundle, self.settings)
                if ident in desired:
                    raise Invalid("Duplicate instance")
                desired[ident], files[ident] = body, dict(bundle["files"])
                old = self.desired.get(ident)
                if old and body != old and (old["desired_state"] == "deleted" or body["revision"] <= old["revision"]):
                    raise Conflict("Stale revision or retired instance")
                if body["desired_state"] != "deleted":
                    # Preserve expiry enforcement in reconciliation, without an
                    # expired sibling blocking delivery of another VPN's CRL.
                    pki.check(body["config"]["pki"], old["config"]["pki"] if old else None, require_current=False)
            if set(self.desired) - set(desired):
                raise Conflict("Snapshot must retain every instance and deletion tombstone")
            if sum(v["desired_state"] != "deleted" for v in desired.values()) > 16:
                raise Invalid("At most 16 active instances")
            for ident, body in desired.items():
                self.reservations(ident, body, desired)
            # No awaits after validation: commit the whole authoritative snapshot
            # in memory. An ACK is valid only for this boot, never durable storage.
            self.desired, self.files = desired, files
            self.sequence, self.controller_id = snapshot["sequence"], snapshot["controller_id"]
            self.snapshot_hash = digest
            LOG.info("snapshot accepted sequence=%s instances=%s", self.sequence, len(desired))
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
                directory = self.settings.work / ident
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
            path = materialize(self.files[ident], self.settings.work / ident)
            item.ready = asyncio.Event()
            item.process = await asyncio.create_subprocess_exec(
                "/usr/sbin/openvpn", "--config", str(path), cwd=str(path.parent), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, start_new_session=True)
            item.reader = asyncio.create_task(self.drain(item.process, item.ready))
            item.started = time.monotonic()
            item.observed = "starting"
        except Exception:
            await self.fail(ident, item, "OpenVPN launch or firewall setup failed")

    async def run(self):
        try:
            while not self.closing:
                async with self.lock:
                    for ident, body in self.desired.items():
                        await self.reconcile(ident, body)
                self.last_tick = time.monotonic()
                await asyncio.sleep(0.5)
        finally:
            await asyncio.gather(*(self.stop(ident, item) for ident, item in self.instances.items()))

    async def close(self):
        self.closing = True
        if self.task:
            await self.task
        if self.settings.work.exists():
            shutil.rmtree(self.settings.work)
        self.desired.clear()
        self.files.clear()
