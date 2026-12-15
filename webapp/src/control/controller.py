"""One supervised loop, database-owned retries, no queue or extra container."""

from datetime import datetime
import hashlib
import hmac
import json
import signal
import ssl
import threading
from urllib.parse import urlsplit
import uuid
import http.client
import socket
import concurrent.futures
import time

from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from . import bundles
from .models import Instance, Daemon
from .destinations import approved_origin, resolve, address_allowed
from .services import lock

DELIVERY_ERRORS = {
    'attached_network_routing_disabled': 'Attached destination blocked. Enable Allow Attached Network Routing or remove the overlapping destination.',
    'subnet_overlap': 'VPN client subnet overlaps a network attached to the daemon. Choose a different VPN subnet.',
    'bind_address_unavailable': 'Bind Address is not assigned to the daemon. Use its local address or leave this field empty.',
    'invalid_configuration': 'Daemon rejected the generated configuration. Check advanced settings, profiles and certificate validity.',
    'snapshot_conflict': 'Daemon rejected stale or conflicting state. Check revisions, session and database recovery history.',
    'database_behind': 'Database history is behind the daemon. Explicit recovery is required; history was not overwritten.',
    'storage_unavailable': 'Daemon could not commit its state to disk and stopped. Check storage and restart after resolving the error.',
}


class DeliveryError(ValueError):
    def __init__(self, code, instance_id=None):
        self.message = DELIVERY_ERRORS.get(code, DELIVERY_ERRORS['invalid_configuration'])
        self.instance_id = instance_id
        super().__init__(self.message)


class Transport:
    def __init__(self, daemon=None, *, allow_pending=False, allow_revoked=False, address=None, credentials=None, lifecycle=False, pinned_server=None):
        from .crypto import decrypt
        daemon = daemon or single_daemon()
        if not allow_revoked and not lifecycle:
            from .models import CertificateAuthority
            from .credential_lifecycle import issuance_allowed
            authority = CertificateAuthority.objects.filter(scope='control').first()
            if authority:
                issuance_allowed(authority)
                current = authority.credentials.filter(purpose='controller').select_related('desired').first()
                if current and current.desired.revoked_at:
                    raise ValueError('Controller identity has been revoked')
        if not daemon.encrypted_identity or (daemon.revoked and not allow_revoked) or (not daemon.provisioned and not allow_pending):
            raise ValueError('Waiting for registered daemon enrollment')
        approved_origin(daemon.origin)
        self.daemon = daemon
        self.allow_revoked = allow_revoked
        self.address = address
        self.last_address = None
        self.peer_fingerprint = None
        identity_data = decrypt(daemon.encrypted_identity)
        self.token = identity_data['token']
        from .credential_delivery import fingerprint
        self.allowed_fingerprints = {pinned_server} if pinned_server else {fingerprint(identity_data['cert'])}
        if not pinned_server and daemon.encrypted_credential_pending:
            self.allowed_fingerprints.add(fingerprint(decrypt(daemon.encrypted_credential_pending)['body']['credentials']['cert']))
        if credentials is None:
            from .credential_runtime import load
            from .models import Installation
            credentials = load() if Installation.objects.filter(pk=1).exists() else None
        if credentials is not None:
            from .credential_runtime import client_context
            context = client_context(credentials)
        else:
            context = ssl.create_default_context(cafile=settings.DAEMON_CA)
            context.load_cert_chain(settings.DAEMON_CERT, settings.DAEMON_KEY)
        self.context = context

    def request(self, path, body=None, *, timeout=5):
        limited = path.startswith('/v2/updates')
        logs = path.startswith('/v2/instances/') and '/logs?' in path
        deadline = time.monotonic() + timeout
        if not self.allow_revoked and Daemon.objects.filter(pk=self.daemon.pk, revoked=True).exists():
            raise ValueError('Daemon revoked')
        # Connect only to an address validated in this resolution. Preserve the
        # approved hostname for SNI/hostname verification; no DNS rebinding gap,
        # proxies, redirects or daemon-supplied destinations.
        if self.address is None:
            hostname, port, address = resolve(self.daemon.origin)
        else:
            parsed = urlsplit(approved_origin(self.daemon.origin))
            if not address_allowed(self.address):
                raise ValueError('Previous endpoint no longer allowed')
            hostname, port, address = parsed.hostname, parsed.port or 443, self.address
        self.last_address = address
        context = self.context
        transport = self
        class PinnedHTTPS(http.client.HTTPSConnection):
            def connect(self):
                raw = socket.create_connection((address, port), timeout=timeout)
                try:
                    self.sock = context.wrap_socket(raw, server_hostname=hostname)
                    transport.peer_fingerprint = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
                    if transport.peer_fingerprint not in transport.allowed_fingerprints:
                        raise ValueError('Daemon certificate is not an issued credential generation')
                except BaseException:
                    raw.close()
                    raise
        connection = PinnedHTTPS(hostname, port, timeout=timeout, context=context)
        timer = None
        try:
            if limited or logs:
                # Socket read timeouts alone reset on each chunk. Bound even
                # a peer that trickles headers or a partial response body.
                connection.connect()
                peer = connection.sock
                def interrupt():
                    try:
                        peer.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                timer = threading.Timer(max(0, deadline - time.monotonic()), interrupt)
                timer.start()
            connection.request('PUT' if body is not None else 'GET', path,
                body=json.dumps(body).encode() if body is not None else None,
                headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.token,
                         **({'X-Spot-Details': '1'} if limited and body is None else {})})
            response = connection.getresponse()
            if (limited or logs) and response.status == 404:
                raise NotImplementedError
            raw = response.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                raise ValueError("Oversized daemon response")
            if response.status not in (200, 202):
                if logs:
                    raise ValueError('Log request rejected')
                if limited:
                    raise ValueError('Update request rejected')
                if response.status in (409, 422, 503):
                    detail = json.loads(raw)
                    ident = detail.get('instance_id')
                    raise DeliveryError(detail.get('code'), str(uuid.UUID(ident)) if ident else None)
                raise ValueError('Daemon request rejected')
            if logs and time.monotonic() > deadline:
                raise TimeoutError
            if limited:
                from .update_wire import decode
                if time.monotonic() > deadline:
                    raise TimeoutError
                return decode(raw)
            return json.loads(raw)
        finally:
            if timer:
                timer.cancel()
            connection.close()


def single_daemon():
    return Daemon.objects.get(revoked=False)


def identity():
    return str(uuid.UUID(bytes=hmac.new(settings.DATA_KEY, b"ianitores-controller-v2", hashlib.sha256).digest()[:16]))


@transaction.atomic
def snapshot(status, daemon=None):
    lock()
    state = Daemon.objects.get(pk=(daemon or single_daemon()).pk)
    if state.revoked:
        raise ValueError('Daemon revoked')
    if status["api_version"] != 2 or str(uuid.UUID(status["boot_id"])) != status["boot_id"]:
        raise ValueError("Unsupported daemon session")
    if status["controller_id"] not in (None, identity()):
        raise ValueError("Controller identity mismatch")
    if status.get('trust_generation', 1) != state.trust_generation:
        raise ValueError('Unconfirmed trust generation')
    if state.provisioned and str(state.boot_id) != status['boot_id']:
        raise ValueError('Unconfirmed daemon boot')
    if type(status["sequence"]) is not int or status["sequence"] > state.sequence:
        # Never silently fast-forward a restored database over live revocations.
        raise DeliveryError('database_behind')
    state.sequence += 1
    state.save()
    instances = []
    for instance in Instance.objects.filter(daemon=state).order_by("id"):
        bundle = instance.bundles.get(revision=instance.revision)
        instances.append({"manifest": bundle.manifest, "files": bundles.inspect(bundle)})
    return {"boot_id": status["boot_id"], "controller_id": identity(),
            "sequence": state.sequence, "instances": instances}


@transaction.atomic
def observe(report, sent, daemon=None):
    lock()
    state = Daemon.objects.get(pk=(daemon or single_daemon()).pk)
    if (state.revoked or state.sequence != sent["sequence"] or report["sequence"] != sent["sequence"] or
            report["boot_id"] != sent["boot_id"] or report["controller_id"] != identity()):
        raise ValueError("Stale daemon observation")
    state.observed_boot_id, state.last_contact, state.error = report["boot_id"], timezone.now(), ""
    state.save()
    expected = {item["manifest"]["instance_id"]: item["manifest"]["revision"] for item in sent["instances"]}
    if Instance.objects.filter(daemon=state, pk__in=expected).count() != len(expected):
        raise ValueError('Cross-daemon observation')
    if {item["id"] for item in report["instances"]} != set(expected):
        raise ValueError("Incomplete daemon report")
    for item in report["instances"]:
        if item["accepted_revision"] != expected[item["id"]]:
            raise ValueError("Unexpected accepted revision")
        Instance.objects.filter(pk=item["id"], daemon=state).update(
            observed_state=item["observed_state"], applied_revision=item["applied_revision"],
            accepted_revision=item["accepted_revision"], daemon_boot_id=report["boot_id"],
            runtime_error=item["error"] or "", diagnostics=item.get('diagnostics') or {},
            observed_at=datetime.fromisoformat(item["observed_at"]) if item["observed_at"] else None)


@transaction.atomic
def unavailable(error=None, daemon=None):
    lock()
    state = Daemon.objects.get(pk=(daemon or single_daemon()).pk)
    state.error = error.message if isinstance(error, DeliveryError) else "Daemon synchronization failed; check control TLS, connectivity and database recovery state."
    state.save()
    instances = Instance.objects.filter(daemon=state)
    instances.update(observed_state="unknown", applied_revision=None, accepted_revision=None)
    if isinstance(error, DeliveryError):
        affected = instances.filter(pk=error.instance_id) if error.instance_id else instances
        affected.update(runtime_error=error.message)


def tick(transport):
    daemon = getattr(transport, 'daemon', None)
    sent = snapshot(transport.request("/v2/status"), daemon)
    report = transport.request("/v2/snapshot", sent)
    observe(report, sent, daemon)
    return report


def sync(daemon_id):
    try:
        close_old_connections()
        daemon = Daemon.objects.get(pk=daemon_id)
        if daemon.revoked:
            if not daemon.shutdown_confirmed and daemon.encrypted_identity:
                result = Transport(daemon, allow_pending=True, allow_revoked=True).request(
                    '/v2/revoke', {'generation': daemon.generation})
                if result.get('revoked') is True and result.get('generation') == daemon.generation:
                    Daemon.objects.filter(pk=daemon.pk, revoked=True, generation=daemon.generation).update(
                        shutdown_confirmed=True, error='Revoked; shutdown confirmed', last_contact=timezone.now())
                    Instance.objects.filter(daemon=daemon).update(observed_state='stopped', applied_revision=None,
                        runtime_error='Daemon registration revoked; shutdown confirmed')
        elif daemon.provisioned:
            from .peer_tokens import sync as sync_token
            sync_token(daemon.pk)
            from .credential_delivery import sync_daemon
            sync_daemon(daemon.pk)
            daemon.refresh_from_db()
            peer = Transport(daemon)
            report = tick(peer)
            if report:
                return report, peer.last_address
    except Exception as error:
        # Never log network/crypto exception bodies or peer-provided text.
        unavailable(error, Daemon.objects.get(pk=daemon_id))
    finally:
        close_old_connections()


def run():
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    # One supervised controller, bounded parallel I/O, at most one task per node.
    # Poll finished futures without waiting on a failing node's network timeout.
    pending, attempted, maintenance = {}, {}, {}
    from .update_sync import worker as update_worker, contact_lost
    # Separate slots prevent accumulated unreachable revoked hosts from starving
    # active delivery. Revocation retries rotate fairly and have no work queue.
    from .credential_scheduler import worker as renewals, POLL_INTERVAL
    renewal_task, last_check = None, float('-inf')
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool, concurrent.futures.ThreadPoolExecutor(max_workers=2) as revocations, concurrent.futures.ThreadPoolExecutor(max_workers=1) as lifecycle, concurrent.futures.ThreadPoolExecutor(max_workers=3) as updates:
        while not stopped.is_set():
            close_old_connections()
            maintenance = {k: v for k, v in maintenance.items() if not v.done()}
            for key, (future, revoked) in pending.items():
                if revoked or not future.done() or future.exception() or key in maintenance:
                    continue
                result = future.result()
                if result:
                    maintenance[key] = updates.submit(update_worker, key, *result)
                else:
                    maintenance[key] = updates.submit(contact_lost, key)
            pending = {key: value for key, value in pending.items() if not value[0].done()}
            if time.monotonic() - last_check >= POLL_INTERVAL and (renewal_task is None or renewal_task.done()):
                renewal_task, last_check = lifecycle.submit(renewals), time.monotonic()
            candidates = (list(Daemon.objects.filter(revoked=False)) + list(Daemon.objects.filter(revoked=True, shutdown_confirmed=False))) if settings.DAEMON_DELIVERY_ENABLED else []
            for daemon in sorted(candidates, key=lambda node: attempted.get(node.pk, 0)):
                if daemon.pk not in pending:
                    if daemon.revoked and sum(revoked for _, revoked in pending.values()) >= 2:
                        continue
                    pending[daemon.pk] = ((revocations if daemon.revoked else pool).submit(sync, daemon.pk), daemon.revoked)
                    attempted[daemon.pk] = time.monotonic()
            stopped.wait(2)
