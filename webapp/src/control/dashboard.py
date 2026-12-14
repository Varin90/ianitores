"""Read-only network summary from the controller's latest observations."""
from django.conf import settings
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone

from .credential_lifecycle import OPEN_STATES
from .models import AuditEvent, CredentialJob, Daemon, Instance, VPNUser
from .operational_status import FRESHNESS, present


def daemon_status(daemon, now):
    if not settings.DAEMON_DELIVERY_ENABLED:
        return 'Sync disabled', 'status-off'
    if daemon.error:
        return 'Synchronization failed', 'status-error'
    if not daemon.last_contact:
        return 'No contact yet', 'status-unknown'
    if abs(now - daemon.last_contact) > FRESHNESS:
        return 'Contact stale', 'pending'
    return 'Reporting', 'status-ok'


def summary(admin):
    now = timezone.now()
    items, _ = present(Instance.objects.exclude(desired_state='deleted'), now=now)
    nodes = Daemon.objects.filter(revoked=False).order_by('name')
    if admin:
        nodes = nodes.select_related('spot', 'update_policy').defer('spot__inventory', 'spot__events')
    daemons = list(nodes)
    alerts = []
    reporting = healthy = 0
    if not settings.DAEMON_DELIVERY_ENABLED:
        alerts.append(('pending', 'Daemon synchronization', 'Disabled · runtime unknown', '#contacts'))
    elif not daemons and items:
        alerts.append(('status-error', 'No active daemons', 'Review assignments', reverse('instances')))
    for daemon in daemons:
        daemon.label, daemon.style = daemon_status(daemon, now)
        if daemon.style == 'status-ok':
            reporting += 1
        elif settings.DAEMON_DELIVERY_ENABLED:
            target = reverse('daemons') if admin else ''
            alerts.append((daemon.style, daemon.name, daemon.label, f'{target}#daemon-{daemon.pk}'))

    for item in items:
        url = reverse('instance', args=[item.pk])
        if item.delivery_style == 'status-error':
            alerts.append(('status-error', item.name, item.delivery_label, url + '?tab=diagnostics#detail'))
        elif item.runtime_style == 'status-error':
            alerts.append(('status-error', item.name, 'Runtime error', url + '?tab=diagnostics#detail'))
        elif item.runtime_style == 'status-unknown':
            if settings.DAEMON_DELIVERY_ENABLED:
                alerts.append(('status-unknown', item.name, item.runtime_label + ' runtime', url + '#detail'))
        elif item.observed_state != item.desired_state:
            alerts.append(('pending', item.name, f'{item.runtime_label} · desired {item.desired_state}', url + '#detail'))
        elif item.delivery_style == 'status-ok' and item.cert_style == 'status-ok':
            healthy += 1
        if item.delivery_style == 'pending' and settings.DAEMON_DELIVERY_ENABLED and item.pending:
            alerts.append(('pending', item.name, item.delivery_label, url + '#detail'))
        if item.cert_style != 'status-ok':
            alerts.append((item.cert_style, item.name, item.cert_label, url + '?tab=certificates#detail'))

    # Group related jobs by authority. Never expose credential inventory to non-admins.
    jobs = CredentialJob.objects.filter(state__in=OPEN_STATES).filter(
        Q(state__in=('failed', 'awaiting-confirmation')) | Q(deadline__lte=now) |
        ~Q(error_code='') | Q(participants__state__in=('failed', 'unreachable')) |
        Q(participants__consumer='operator-browser-trust', participants__state='awaiting-trust') |
        Q(state='staged', credential__authority__scope='browser', credential__purpose='ca'))
    if admin:
        for authority, scope, name in jobs.values_list(
                'credential__authority_id', 'credential__authority__scope',
                'credential__authority__instance__name').distinct():
            alerts.append(('pending', name or scope.title(), 'Credential operation needs review',
                           reverse('ca-detail', args=[authority])))
    elif jobs.exists():
        alerts.append(('pending', 'Credential operation', 'Contact an administrator', None))

    events = AuditEvent.objects.all()
    if admin:
        from .update_policy import attach
        attach(daemons)
        for node in daemons:
            if node.software['alerts']:
                alerts.append(('pending', node.name, ' · '.join(node.software['alerts']),
                               reverse('daemon-updates', args=[node.pk])))
    else:
        events = events.exclude(action__startswith='updates.')
    alerts.sort(key=lambda row: {'status-error': 0, 'status-unknown': 1, 'pending': 2}[row[0]])
    if not settings.DAEMON_DELIVERY_ENABLED:
        health, style = 'Synchronization disabled', 'status-off'
    elif alerts:
        health, style = 'Network needs attention', alerts[0][0]
    elif not items:
        health, style = 'No instances configured', 'status-off'
    else:
        health, style = 'All instances in sync', 'status-ok'
    return {'instances': items, 'contacts': daemons, 'alerts': alerts, 'health': health,
            'health_style': style, 'healthy': healthy, 'reporting': reporting, 'checked': now,
            'last_observation': max((i.observed_at for i in items if i.observed_at), default=None),
            'enabled_users': VPNUser.objects.filter(enabled=True).count(),
            'events': events[:5]}
