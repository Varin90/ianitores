from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied


def can_manage(user):
    return user.is_authenticated and (user.is_superuser or user.groups.filter(name="Operators").exists())


def permitted(admin=False):
    def decorate(view):
        @login_required
        @wraps(view)
        def guarded(request, *args, **kwargs):
            if not (request.user.is_superuser if admin else can_manage(request.user)):
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return guarded
    return decorate
