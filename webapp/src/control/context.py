from django.conf import settings
from django.db.models import F
from .auth import can_manage
from .models import Daemon, Instance, VPNGroup, VPNUser


# Each nested route belongs to one sidebar destination and breadcrumb.
NAVIGATION = (
    ('Management', (
        ('overview', 'Overview', 'grid', {}),
        ('instances', 'Instances', 'server', {
            'instance': 'Instance details', 'instance-new': 'Create instance',
            'instance-edit': 'Edit instance', 'instance-action': 'Confirm request'}),
        ('users', 'VPN users', 'user', {
            'user-edit': 'Edit VPN user', 'user-new': 'Create VPN user', 'users-delete': 'Delete users'}),
        ('groups', 'Groups', 'group', {
            'group-edit': 'Edit group', 'group-new': 'Create group', 'group-delete': 'Delete group'}),
    )),
    ('Infrastructure', (
        ('daemons', 'Daemons', 'daemon', {
            'daemon-action': 'Manage daemon', 'daemon-register': 'Register daemon',
            'fleet-updates': 'Fleet update defaults', 'daemon-updates': 'Software updates'}),
        ('ca-management', 'CA Management', 'certificate', {
            'ca-detail': 'Authority details', 'ca-configure': 'Configure authority',
            'ca-action': 'Credential action', 'ca-job-action': 'Lifecycle action',
            'peer-tokens': 'Peer tokens', 'https-source': 'HTTPS certificate source'}),
    )),
    ('System', (
        ('activity', 'Activity', 'activity', {}),
        ('administration', 'Administration', 'settings', {
            'account-new': 'Create account', 'account-edit': 'Edit account'}),
    )),
)


def navigation(route, admin, counts):
    groups = []
    breadcrumb = None
    for heading, destinations in NAVIGATION:
        links = []
        for name, label, icon, children in destinations:
            if not admin and name in ('daemons', 'ca-management', 'administration'):
                continue
            if route in children:
                breadcrumb = {'parent': name, 'label': label, 'page': children[route]}
            links.append({'name': name, 'label': label, 'icon': icon, 'count': counts.get(name),
                          'current': route == name or route in children})
        if links:
            groups.append((heading, links))
    return groups, breadcrumb


def shell(request):
    if not request.user.is_authenticated:
        return {}
    instances = Instance.objects.exclude(desired_state="deleted")
    daemons = Daemon.objects.filter(revoked=False).order_by('name')
    counts = {"instances": instances.count(), "users": VPNUser.objects.count(), "groups": VPNGroup.objects.count(),
              "pending": instances.exclude(applied_revision=F("revision")).count()}
    if request.user.is_superuser:
        counts['daemons'] = daemons.count()
    route = getattr(request.resolver_match, "url_name", "")
    groups, breadcrumb = navigation(route, request.user.is_superuser, counts)
    return {"counts": counts, "navigation": groups, "breadcrumb": breadcrumb,
            "delivery_enabled": settings.DAEMON_DELIVERY_ENABLED,
            'daemon_states': daemons,
            "can_manage": can_manage(request.user), "section": route}
