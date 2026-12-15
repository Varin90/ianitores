"""On-demand diagnostics only; never put OpenVPN output in model state."""
import base64
import http.client
import math
import re
from urllib.parse import urlencode

from django.core import signing
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .auth import permitted
from .controller import Transport, identity
from .models import Instance
from .services import audit


CURSOR = re.compile(r'[0-9a-f]{32}:[1-9][0-9]{0,17}')


def timestamp(value):
    return type(value) in (float, int) and math.isfinite(value) and 0 < value < 10**11


def checked(page, ident):
    if not isinstance(page, dict) or page.get('instance') != str(ident):
        raise ValueError
    result = {}
    for key in ('reset', 'more', 'loss', 'expired'):
        if type(page[key]) is not bool:
            raise ValueError
        result[key] = page[key]
    for key in ('oldest', 'newest'):
        edge = page[key]
        if edge is not None and (not isinstance(edge, list) or len(edge) != 2 or
                                 not CURSOR.fullmatch(edge[0]) or not timestamp(edge[1])):
            raise ValueError
        result[key] = edge
    rows = page['rows']
    if not isinstance(rows, list) or len(rows) > 256:
        raise ValueError
    for row in rows:
        if not isinstance(row, list) or len(row) != 5:
            raise ValueError
        cursor, stamp, generation, data, marker = row
        if (not CURSOR.fullmatch(cursor) or not timestamp(stamp)
                or not re.fullmatch('[a-f0-9]{32}|', generation)
                or not isinstance(marker, str) or len(marker) > 256
                or not isinstance(data, str) or len(base64.b64decode(data, validate=True)) > 16384):
            raise ValueError
    return dict(result, rows=rows)


@never_cache
@require_POST
@permitted()
def logs(request, instance_id):
    # Operators have fleet-wide instance management in the existing role model.
    eligible = Instance.objects.filter(pk=instance_id, daemon__revoked=False,
                                       daemon__provisioned=True).exclude(desired_state='deleted')
    instance = eligible.select_related('daemon').first()
    if not instance:
        return JsonResponse({'error': 'unavailable'}, status=403)
    daemon = instance.daemon
    direction = request.POST.get('direction', 'tail')
    cursor = request.POST.get('cursor', '')
    if direction not in ('tail', 'before', 'after') or (
            not CURSOR.fullmatch(cursor) if direction != 'tail' else bool(cursor)):
        return JsonResponse({'error': 'invalid'}, status=400)
    action = 'export' if request.POST.get('export') == '1' else 'view'
    # Audit opening the viewer or starting an export, not every two-second poll.
    scope = [str(x) for x in (request.user.pk, instance_id, daemon.pk, daemon.enrollment_id, action)]
    ticket = request.POST.get('ticket', '')
    try:
        current = signing.loads(ticket, salt='vpn-log-access', max_age=900) if ticket else None
    except signing.BadSignature:
        current = None
    if current != scope:
        audit(request.user, 'vpn.logs.' + action, instance_id)
        ticket = signing.dumps(scope, salt='vpn-log-access')
    query = urlencode(dict(controller=identity(), daemon=daemon.pk, enrollment=daemon.enrollment_id,
                           direction=direction, cursor=cursor))
    try:
        raw = Transport(daemon).request(f'/v2/instances/{instance_id}/logs?{query}', timeout=5)
        page = checked(raw, instance_id)
    except NotImplementedError:
        return JsonResponse({'error': 'unsupported'}, status=501)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, http.client.HTTPException):
        return JsonResponse({'error': 'offline', 'ticket': ticket}, status=503)
    if not eligible.filter(daemon_id=daemon.pk, daemon__enrollment_id=daemon.enrollment_id).exists():
        return JsonResponse({'error': 'unavailable'}, status=403)
    return JsonResponse(dict(page, ticket=ticket))
