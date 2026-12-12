"""Presentation only: never infer a running process from revision delivery."""
from datetime import timedelta

from cryptography import x509
from django.conf import settings
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.timesince import timesince

from . import bundles
from .models import Instance
from .options import options


# The controller normally polls every two seconds. Allow for slow snapshots.
FRESHNESS = timedelta(minutes=1)


def certificate_status(instance, now):
    """Display thresholds only; renewal scheduling remains policy-driven."""
    if instance.desired_state == 'deleted':
        return 'Retired', 'status-off'
    expired, soon = [], []
    for label, expiry, warning in (
        ('Server certificate', instance.certificate_expires, timedelta(days=30)),
        ('CRL', instance.crl_expires, timedelta(days=1)),
    ):
        if expiry <= now:
            expired.append(label)
        elif expiry <= now + warning:
            soon.append(label)
    if expired:
        return ' and '.join(expired) + ' expired', 'status-error'
    if soon:
        return ' and '.join(soon) + ' expiring soon', 'pending'
    return 'Within lifetime', 'status-ok'


def describe(instance, now):
    daemon = instance.daemon
    instance.cert_label, instance.cert_style = certificate_status(instance, now)
    instance.observation_age = ''
    if instance.observed_at:
        seconds = int((now - instance.observed_at).total_seconds())
        if seconds < -60:
            instance.observation_age = 'Timestamp ahead of server'
        elif seconds < 60:
            instance.observation_age = f'{max(seconds, 0)}s ago'
        else:
            instance.observation_age = timesince(instance.observed_at, now) + ' ago'
    instance.protocol_label = options(instance.configuration)['protocol'].upper()
    instance.runtime_label = 'Unknown'
    instance.runtime_style = 'status-unknown'
    instance.delivery_style = 'pending'
    instance.delivery_label = 'Pending delivery'
    instance.delivery_note = ''
    instance.crl_bundle_applied = False

    if daemon.revoked:
        instance.delivery_label = 'Daemon revoked'
        instance.delivery_style = 'status-error'
        instance.delivery_note = 'Daemon registration revoked.'
        if daemon.shutdown_confirmed:
            instance.runtime_label = 'Stopped (shutdown confirmed)'
            instance.runtime_style = 'status-off'
        return
    if not settings.DAEMON_DELIVERY_ENABLED:
        instance.delivery_label = 'Delivery disabled'
        instance.delivery_note = 'Daemon synchronization disabled. Runtime state is unknown.'
        return
    if daemon.error:
        instance.delivery_label = 'Synchronization failed'
        instance.delivery_style = 'status-error'
        instance.delivery_note = daemon.error
        return
    if not daemon.last_contact or not instance.observed_at:
        instance.delivery_note = 'No daemon observation yet.'
        return
    if any(abs(now - stamp) > FRESHNESS for stamp in (daemon.last_contact, instance.observed_at)):
        instance.delivery_label = 'Delivery unconfirmed'
        instance.delivery_note = 'Stale observation. Check daemon connectivity and clock settings.'
        instance.runtime_label = 'Unknown (stale)'
        return

    state = instance.observed_state
    desired = 'stopped' if instance.desired_state == 'deleted' else instance.desired_state
    instance.runtime_label = state.title()
    if state == 'failed' or instance.runtime_error:
        instance.runtime_style = 'status-error'
    elif state == 'unknown':
        instance.runtime_style = 'status-unknown'
    elif state != desired:
        instance.runtime_style = 'pending'
    elif state == 'running':
        instance.runtime_style = 'status-ok'
    elif state == 'stopped':
        instance.runtime_style = 'status-off'

    if not instance.pending:
        instance.delivery_label = 'Applied'
        instance.delivery_style = 'status-ok'
        instance.crl_bundle_applied = instance.desired_state != 'deleted'
    elif instance.accepted_revision == instance.revision:
        instance.delivery_label = 'Accepted · application pending'
        instance.delivery_note = 'The daemon accepted this revision but has not confirmed application.'
    else:
        instance.delivery_note = 'Waiting for the daemon to accept this revision.'


def present(items, selected_id=None, *, now=None):
    """Use one freshness boundary and the same row for list and detail."""
    now = now or timezone.now()
    rows = list(items.select_related('daemon'))
    selected = None
    for row in rows:
        describe(row, now)
        if str(row.pk) == str(selected_id):
            selected = row
    if selected_id and not selected:
        selected = get_object_or_404(Instance.objects.select_related('daemon'), pk=selected_id)
        describe(selected, now)
    return rows, selected


def applied_revocations(instance, bundle):
    """Check actual serials, including overlapping issuer CRLs during rotation."""
    if not instance.crl_bundle_applied or not bundle or bundle.revision != instance.revision:
        return set()
    pem = bundles.inspect(bundle)['crl.pem']
    marker = '-----BEGIN X509 CRL-----'
    return {format(entry.serial_number, 'x')
            for block in pem.split(marker)[1:]
            for entry in x509.load_pem_x509_crl((marker + block).encode())}
