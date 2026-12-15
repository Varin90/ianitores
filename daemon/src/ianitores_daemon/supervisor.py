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
from .options import pools, overlaps, device_limit
from .state import SnapshotStore, canonical, atomic_write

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
        self.admission = None
        self.diagnostics = {'output_bytes': 0, 'output_lines': 0, 'denied_connections': 0}
        self.generation = ''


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
        self.logs = None
        self.lock = asyncio.Lock()
        self.task = None
        self.closing = False
        self.last_tick = time.monotonic()
        self.store = SnapshotStore(settings.state or settings.work.parent / 'accepted',
                                   settings.client_id + ':' + (settings.state_token or settings.peer_token))
        self.revocation_path = self.store.path.parent / 'revoked.json'
        self.revoked = False
        self.generation = 1
        if self.revocation_path.exists():
            if self.revocation_path.is_symlink() or self.revocation_path.stat().st_mode & 0o077:
                raise ValueError('Unsafe revocation state')
            record = json.loads(self.revocation_path.read_text())
            if (set(record) != {'binding', 'generation'} or record['binding'] != self.store.binding or
                    type(record['generation']) is not int or record['generation'] < 2):
                raise ValueError('Invalid revocation state; operator recovery required')
            self.revoked, self.generation = True, record['generation']

    def reservations(self, ident, body, desired, restoring=False):
        if body["desired_state"] == "deleted":
            return
        config = body["config"]
        if not restoring:
            try:
                self.network.validate(config)
            except Invalid as exc:
                old = self.desired.get(ident)
                disabling = (old and old.get('config') and not config.get('allow_attached_network_routing', False)
                             and (old['config'].get('allow_attached_network_routing', False) or old == body))
                if exc.code != 'attached_network_routing_disabled' or not disabling:
                    raise
                # Commit an explicit disable even if old routes conflict. Runtime
                # validation then stops the VPN; retaining the formerly enabled
                # generation on disk would restore unintended access after restart.
        self.check_overlap(ident, config, desired)

    @staticmethod
    def check_overlap(ident, config, desired):
        for other, value in desired.items():
            if other == ident or value["desired_state"] == "deleted":
                continue
            c = value["config"]
            if config["port"] == c["port"] or interface(other) == interface(ident) or any(overlaps(a, b) for a in pools(config) for b in pools(c)):
                raise Conflict("Port, interface or subnet already reserved")
            import ipaddress
            if any(overlaps(ipaddress.ip_network(n), p) for n in config['allowed_destinations'] for p in pools(c)) or any(overlaps(ipaddress.ip_network(n), p) for n in c['allowed_destinations'] for p in pools(config)):
                raise Conflict("Destinations overlap another VPN instance")

    def report(self):
        return {"api_version": 2, "boot_id": self.boot_id, "sequence": self.sequence,
                'revoked': self.revoked, 'generation': self.generation,
                'trust_generation': self.settings.trust_generation,
                'credentials': self.credentials.report() if hasattr(self, 'credentials') else None,
                "controller_id": self.controller_id,
                "instances": [self.status(i) for i in self.desired]}

    async def restore(self):
        saved = self.store.load()
        if saved is not None:
            await self.accept_snapshot({**saved, 'boot_id': self.boot_id}, restoring=True)

    async def accept_snapshot(self, snapshot, restoring=False):
        fields(snapshot, ("boot_id", "controller_id", "sequence", "instances"))
        instance_id(snapshot["controller_id"])
        integer(snapshot["sequence"], 1, 2**53 - 1)
        if not isinstance(snapshot["instances"], list) or len(snapshot["instances"]) > 256:
            raise Invalid("Snapshot capacity exceeded")
        content = {k: v for k, v in snapshot.items() if k != 'boot_id'}
        digest = hashlib.sha256(canonical(content)).hexdigest()
        async with self.lock:
            if self.closing or self.revoked and not restoring:
                raise Invalid('Daemon is stopping; no further state accepted', 'storage_unavailable')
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
                if (getattr(self, 'package_commit', False) and body != old
                        and body['desired_state'] not in ('stopped', 'deleted')):
                    raise Conflict('Package commit in progress')
                if old and body != old and (old["desired_state"] == "deleted" or body["revision"] <= old["revision"]):
                    raise Conflict("Stale revision or retired instance")
                if body["desired_state"] != "deleted":
                    # Preserve expiry enforcement in reconciliation, without an
                    # expired sibling blocking delivery of another VPN's CRL.
                    pki.check(body["config"]["pki"], old["config"]["pki"] if old else None, require_current=False,
                              allowed=self.credentials.instance_trust(ident, historical=True) if hasattr(self, 'credentials') else None)
            if set(self.desired) - set(desired):
                raise Conflict("Snapshot must retain every instance and deletion tombstone")
            if sum(v["desired_state"] != "deleted" for v in desired.values()) > 16:
                raise Invalid("At most 16 active instances")
            for ident, body in desired.items():
                try:
                    self.reservations(ident, body, desired, restoring)
                except Invalid as exc:
                    exc.instance_id = ident
                    raise
            if not restoring:
                try:
                    self.store.commit(content)
                except OSError:
                    # A directory fsync can fail after rename. Stop rather than
                    # continue under an uncertain durable/in-memory generation.
                    self.closing = True
                    raise Invalid('Snapshot storage unavailable; daemon stopped', 'storage_unavailable') from None
            # Complete generation is on disk before either memory publication or ACK.
            self.desired, self.files = desired, files
            if self.logs:
                self.logs.retain(desired)
            self.sequence, self.controller_id = snapshot["sequence"], snapshot["controller_id"]
            self.snapshot_hash = digest
            LOG.info("snapshot accepted sequence=%s instances=%s", self.sequence, len(desired))
            return True

    async def revoke(self, generation):
        integer(generation, 2, 2**31 - 1)
        async with self.lock:
            if generation < self.generation:
                raise Conflict('Stale revocation generation')
            self.revocation_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                atomic_write(self.revocation_path, canonical({'binding': self.store.binding, 'generation': generation}))
            except OSError:
                self.closing, self.revoked = True, True
                for ident, item in self.instances.items():
                    await self.stop(ident, item)
                raise Invalid('Revocation storage unavailable; daemon stopped', 'storage_unavailable') from None
            self.revoked, self.generation = True, generation
            if self.logs:
                self.logs.retain({})
            for ident, item in self.instances.items():
                await self.stop(ident, item)
            return {'revoked': True, 'generation': generation}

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
                "observed_at": item.observed_at,
                'diagnostics': dict(item.diagnostics) if body.get('config', {}).get('debug_output', False) else None}

    async def drain(self, proc, ready, counters, ident=None, generation=None):
        tail = b""
        partial = b""
        while True:
            # Verbosity 5 can emit packet activity without a newline. Flush
            # that fragment after a quiet interval rather than waiting for EOF.
            try:
                async with asyncio.timeout(1 if partial else None):
                    chunk = await proc.stdout.read(4096)
            except TimeoutError:
                self.logs.emit(ident, generation, partial)
                partial = b''
                continue
            if not chunk:
                break
            counters['output_bytes'] = min(2**53 - 1, counters['output_bytes'] + len(chunk))
            counters['output_lines'] = min(2**53 - 1, counters['output_lines'] + chunk.count(b'\n'))
            tail = (tail + chunk)[-8192:]
            if b"Initialization Sequence Completed" in tail:
                ready.set()
            # Keep raw output out of service logs. Bound unterminated lines
            # without changing any bytes, including CRLF and invalid UTF-8.
            if self.logs and ident:
                partial += chunk
                while partial:
                    end = partial.find(b'\n', 0, 16384) + 1
                    if not end and len(partial) < 16384:
                        break
                    end = end or 16384
                    self.logs.emit(ident, generation, partial[:end])
                    partial = partial[end:]
        if partial:
            self.logs.emit(ident, generation, partial)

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
            if self.logs:
                self.logs.emit(ident, item.generation, marker=f'Stopped (exit {proc.returncode})')
            item.process = None
        if item.admission:
            item.admission.cancel()
            await asyncio.gather(item.admission, return_exceptions=True)
            item.admission = None
        await self.network.remove(ident)
        (self.settings.runtime / (ident + ".sock")).unlink(missing_ok=True)
        item.observed = "stopped"

    async def fail(self, ident, item, message):
        await self.stop(ident, item)
        item.failures += 1
        item.retry_at = time.monotonic() + min(60, 2 ** min(item.failures, 6))
        item.observed = "failed"
        item.error = message
        if self.logs:
            self.logs.emit(ident, item.generation, marker=message)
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
            pki.check(body["config"]["pki"], allowed=self.credentials.instance_trust(ident) if hasattr(self, 'credentials') else None)
            self.network.validate(body['config'])
        except Invalid as exc:
            if item.observed != "failed" or item.process:
                await self.fail(ident, item, 'Attached network routing disabled; remove conflicting destinations to run' if exc.code == 'attached_network_routing_disabled' else "Trust or current network policy invalid; check expiry and attached networks")
            return
        if item.process:
            if item.admission and item.admission.done():
                # Losing admission must never leave unmanaged connections alive.
                await self.fail(ident, item, 'Device admission unavailable')
                return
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
        restarting = bool(item.generation)
        item.generation = uuid4().hex
        if self.logs:
            self.logs.emit(ident, item.generation, marker='Restarting' if restarting else 'Starting')
        try:
            await self.network.install(ident, body["config"])
            path = materialize(self.files[ident], self.settings.work / ident)
            item.ready = asyncio.Event()
            item.process = await asyncio.create_subprocess_exec(
                "/usr/sbin/openvpn", "--config", str(path), cwd=str(path.parent), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, start_new_session=True)
            item.reader = asyncio.create_task(self.drain(item.process, item.ready, item.diagnostics,
                                                         ident, item.generation))
            if device_limit(body['config']) is not None:
                from .admission import manage
                item.admission = asyncio.create_task(manage(self.settings.runtime / (ident + '.sock'),
                    body['config'], item.process, item.diagnostics))
            item.started = time.monotonic()
            item.observed = "starting"
        except Exception:
            await self.fail(ident, item, "OpenVPN launch or firewall setup failed")

    async def run(self):
        discovered = 0
        try:
            while not self.closing:
                if hasattr(self.network, 'discover') and time.monotonic() - discovered > 5:
                    try:
                        await self.network.discover()
                    except Exception:
                        self.network.discovery_error = True
                    discovered = time.monotonic()
                async with self.lock:
                    for ident, body in self.desired.items():
                        if self.revoked:
                            if ident in self.instances:
                                await self.stop(ident, self.instances[ident])
                        else:
                            await self.reconcile(ident, body)
                self.last_tick = time.monotonic()
                await asyncio.sleep(0.5)
        finally:
            await asyncio.gather(*(self.stop(ident, item) for ident, item in self.instances.items()))

    async def close(self):
        self.closing = True
        if self.task:
            await self.task
        if self.logs:
            await self.logs.close()
        if self.settings.work.exists():
            shutil.rmtree(self.settings.work)
        self.desired.clear()
        self.files.clear()
