"""One supervised loop, database-owned retries, no queue or extra container."""

from datetime import datetime
import hashlib
import hmac
import json
import signal
import ssl
import threading
from urllib.parse import urlsplit
import urllib.request
import urllib.error
import uuid

from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from . import bundles
from .models import ControllerState, Instance, Daemon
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
    def __init__(self):
        from .crypto import decrypt
        daemon = Daemon.objects.filter(revoked=False, encrypted_identity__isnull=False).first()
        if daemon is None:
            raise ValueError('Waiting for registered daemon enrollment')
        if daemon.origin != settings.DAEMON_URL:
            raise ValueError('Unapproved daemon origin')
        self.token = decrypt(daemon.encrypted_identity)['token']
        origin = urlsplit(settings.DAEMON_URL)
        if origin.scheme != "https" or not origin.hostname or origin.username or origin.path or origin.query or origin.fragment:
            raise ValueError("Daemon URL must be an HTTPS origin")
        context = ssl.create_default_context(cafile=settings.DAEMON_CA)
        context.load_cert_chain(settings.DAEMON_CERT, settings.DAEMON_KEY)
        # A private control channel must never be redirected or use host proxies.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPSHandler(context=context))

    def request(self, path, body=None):
        request = urllib.request.Request(settings.DAEMON_URL + path,
                  data=json.dumps(body).encode() if body is not None else None,
                  headers={"Content-Type": "application/json", 'Authorization': 'Bearer ' + self.token}, method="PUT" if body is not None else "GET")
        try:
            response = self.client.open(request, timeout=10)
        except urllib.error.HTTPError as error:
            if error.code not in (409, 422, 503):
                raise
            try:
                detail = json.loads(error.read(4097))
                ident = detail.get('instance_id')
                if ident is not None:
                    ident = str(uuid.UUID(ident))
                raise DeliveryError(detail.get('code'), ident) from None
            except (json.JSONDecodeError, TypeError, AttributeError):
                raise DeliveryError('invalid_configuration') from None
        with response:
            raw = response.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                raise ValueError("Oversized daemon response")
            return json.loads(raw)


def identity():
    return str(uuid.UUID(bytes=hmac.new(settings.DATA_KEY, b"ianitores-controller-v2", hashlib.sha256).digest()[:16]))


@transaction.atomic
def snapshot(status):
    lock()
    state, _ = ControllerState.objects.get_or_create(pk=1)
    if status["api_version"] != 2 or str(uuid.UUID(status["boot_id"])) != status["boot_id"]:
        raise ValueError("Unsupported daemon session")
    if status["controller_id"] not in (None, identity()):
        raise ValueError("Controller identity mismatch")
    if type(status["sequence"]) is not int or status["sequence"] > state.sequence:
        # Never silently fast-forward a restored database over live revocations.
        raise DeliveryError('database_behind')
    state.sequence += 1
    state.save()
    instances = []
    for instance in Instance.objects.order_by("id"):
        bundle = instance.bundles.get(revision=instance.revision)
        instances.append({"manifest": bundle.manifest, "files": bundles.inspect(bundle)})
    return {"boot_id": status["boot_id"], "controller_id": identity(),
            "sequence": state.sequence, "instances": instances}


@transaction.atomic
def observe(report, sent):
    lock()
    state = ControllerState.objects.get(pk=1)
    if (state.sequence != sent["sequence"] or report["sequence"] != sent["sequence"] or
            report["boot_id"] != sent["boot_id"] or report["controller_id"] != identity()):
        raise ValueError("Stale daemon observation")
    state.boot_id, state.last_contact, state.error = report["boot_id"], timezone.now(), ""
    state.save()
    expected = {item["manifest"]["instance_id"]: item["manifest"]["revision"] for item in sent["instances"]}
    if {item["id"] for item in report["instances"]} != set(expected):
        raise ValueError("Incomplete daemon report")
    for item in report["instances"]:
        if item["accepted_revision"] != expected[item["id"]]:
            raise ValueError("Unexpected accepted revision")
        Instance.objects.filter(pk=item["id"]).update(
            observed_state=item["observed_state"], applied_revision=item["applied_revision"],
            accepted_revision=item["accepted_revision"], daemon_boot_id=report["boot_id"],
            runtime_error=item["error"] or "", diagnostics=item.get('diagnostics') or {},
            observed_at=datetime.fromisoformat(item["observed_at"]) if item["observed_at"] else None)


@transaction.atomic
def unavailable(error=None):
    lock()
    state, _ = ControllerState.objects.get_or_create(pk=1)
    state.error = error.message if isinstance(error, DeliveryError) else "Daemon synchronization failed; check control TLS, connectivity and database recovery state."
    state.save()
    Instance.objects.update(observed_state="unknown", applied_revision=None, accepted_revision=None)
    if isinstance(error, DeliveryError):
        affected = Instance.objects.filter(pk=error.instance_id) if error.instance_id else Instance.objects.all()
        affected.update(runtime_error=error.message)


def tick(transport):
    sent = snapshot(transport.request("/v2/status"))
    report = transport.request("/v2/snapshot", sent)
    observe(report, sent)


def run():
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    while not stopped.is_set():
        try:
            close_old_connections()
            tick(Transport())
        except Exception as error:
            # Exception bodies may contain private bundle data or credentials.
            unavailable(error)
        stopped.wait(2)
