from django.conf import settings
from django.db.models import F
from .auth import can_manage
from .models import Daemon, Instance, VPNGroup, VPNUser


def shell(request):
    if not request.user.is_authenticated:
        return {}
    instances = Instance.objects.exclude(desired_state="deleted")
    return {"counts": {"instances": instances.count(), "users": VPNUser.objects.count(), "groups": VPNGroup.objects.count(),
                       "pending": instances.exclude(applied_revision=F("revision")).count()},
            "delivery_enabled": settings.DAEMON_DELIVERY_ENABLED,
            "controller": Daemon.objects.filter(revoked=False).order_by('-last_contact').first(),
            'daemon_states': Daemon.objects.filter(revoked=False).order_by('name'),
            "can_manage": can_manage(request.user), "section": getattr(request.resolver_match, "url_name", "")}
