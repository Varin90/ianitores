from .auth import can_manage
from .models import Instance, VPNGroup, VPNUser


def shell(request):
    if not request.user.is_authenticated:
        return {}
    instances = Instance.objects.exclude(desired_state="deleted")
    return {"counts": {"instances": instances.count(), "users": VPNUser.objects.count(), "groups": VPNGroup.objects.count(),
                       "pending": instances.filter(applied_revision__isnull=True).count()},
            "can_manage": can_manage(request.user), "section": getattr(request.resolver_match, "url_name", "")}
