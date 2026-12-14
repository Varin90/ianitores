import hashlib
import hmac
import io
import zipfile
from datetime import timedelta
from urllib.parse import urlencode
from uuid import UUID

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.core import signing
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection, transaction
from django.db.models import Count, Prefetch, Q
from django.http import HttpResponse, JsonResponse, QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from . import bundles, dashboard, operational_status, services
from .auth import permitted
from .forms import AccountForm, ActivityFilterForm, DeviceForm, InstanceForm, VPNGroupForm, VPNUserForm, DaemonForm
from .models import AuditEvent, DeviceCertificate, Instance, LoginThrottle, VPNGroup, VPNUser


def health(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        # A readiness probe checks migrated tables, not merely database connectivity.
        Instance.objects.exists()
        return JsonResponse({"ready": True})
    except Exception:
        return JsonResponse({"ready": False}, status=503)


@require_http_methods(["GET", "POST"])
def sign_in(request):
    if request.user.is_authenticated:
        return redirect("instances")
    form = AuthenticationForm(request, data=request.POST or None)
    limited = False
    if request.method == "POST":
        username = request.POST.get("username", "")[:150].casefold()
        # Account-wide bucket prevents bypassing limits by changing client addresses.
        fingerprint = hmac.new(settings.SECRET_KEY.encode(), username.encode(), hashlib.sha256).hexdigest()
        with transaction.atomic():
            now = timezone.now()
            bucket, _ = LoginThrottle.objects.select_for_update().get_or_create(fingerprint=fingerprint, defaults={"window_start": now})
            if now - bucket.window_start > timedelta(minutes=15):
                bucket.attempts, bucket.window_start = 0, now
            limited = bucket.attempts >= 10
            if not limited:
                bucket.attempts += 1
            bucket.save()
        if limited:
            form.add_error(None, "Too many login attempts. Try again after 15 minutes.")
        elif form.is_valid():
            login(request, form.get_user())
            LoginThrottle.objects.filter(pk=fingerprint).delete()
            services.audit(request.user, "account.login", request.user.username)
            return redirect("instances")
    return render(request, "control/login.html", {"form": form}, status=429 if limited else 200)


@login_required
@require_POST
def sign_out(request):
    logout(request)
    return redirect("login")


@login_required
def overview(request):
    return render(request, "control/overview.html", dashboard.summary(request.user.is_superuser))


INSTANCE_TABS = (('status', 'Overview'), ('configuration', 'Configuration'), ('access', 'Access'),
                 ('certificates', 'Certificates'), ('diagnostics', 'Diagnostics'))


def instance_options(request):
    state = request.GET.get('state', 'all')
    tab = request.GET.get('tab', 'status')
    return {'state': state if state in ('running', 'stopped', 'deleted') else 'all',
            'q': request.GET.get('q', '').strip()[:100],
            'tab': tab if tab in dict(INSTANCE_TABS) else 'status'}


def instance_return(request, instance_id):
    # Only carry recognized list options back to this instance, never an arbitrary URL.
    url = reverse('instance', args=[instance_id])
    return url + '?' + urlencode(instance_options(request)) + '#detail' if request.GET else url


@login_required
def instances(request, instance_id=None):
    items = Instance.objects.all()
    options = instance_options(request)
    state, query, tab = options['state'], options['q'], options['tab']
    if state == "deleted":
        items = items.filter(desired_state="deleted")
    else:
        items = items.exclude(desired_state="deleted")
        if state in ("running", "stopped"):
            items = items.filter(desired_state=state)
    if query:
        items = items.filter(Q(name__icontains=query) | Q(description__icontains=query))
    items, selected = operational_status.present(items, instance_id)
    if not instance_id and items:
        selected = items[0]
    bundle = selected.bundles.filter(revision=selected.revision).first() if selected else None
    grants = selected.vpn_groups.annotate(member_count=Count('members')) if selected and tab == 'access' else []
    config = bundles.inspect(bundle).get("server.conf", "") if bundle and tab == "configuration" else ""
    devices = selected.devices.select_related('user') if selected and tab == 'certificates' else []
    applied = operational_status.applied_revocations(selected, bundle) if any(d.revoked_at for d in devices) else set()
    return render(request, "control/instances.html", {"instances": items, "selected": selected, "bundle": bundle,
                  "devices": devices, "applied_revocations": applied,
                  **options, "tabs": INSTANCE_TABS, "options": QueryDict(urlencode(options)), "grants": grants,
                  "config_text": config, "device_form": DeviceForm(),
                  "events": (AuditEvent.objects.all() if request.user.is_superuser else
                             AuditEvent.objects.exclude(action__startswith='updates.'))[:4]})


@permitted()
@require_http_methods(["GET", "POST"])
def instance_edit(request, instance_id=None):
    instance = get_object_or_404(Instance, pk=instance_id) if instance_id else None
    form = InstanceForm.for_instance(instance, request.POST or None) if instance else InstanceForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            instance = services.save_instance(request.user, form.cleaned_data, instance_id)
            messages.success(request, "Configuration generated and saved for daemon delivery.")
            return redirect(instance_return(request, instance.id))
        except ValidationError as exc:
            form.add_error(None, exc)
    return render(request, "control/form.html", {"form": form, "title": "Edit instance" if instance else "Create instance",
                  "cancel_url": instance_return(request, instance_id) if instance_id else
                                reverse('instances') + ('?' + urlencode(instance_options(request)) if request.GET else ''),
                  "subtitle": "Settings and generated files are stored in the database. Instances are created stopped."})


@permitted()
@require_http_methods(["GET", "POST"])
def instance_action(request, instance_id, action):
    instance = get_object_or_404(Instance, pk=instance_id)
    if action not in ("start", "stop", "restart", "retire", "renew-crl"):
        return HttpResponse(status=404)
    if request.method == "POST":
        try:
            services.instance_action(request.user, instance_id, action)
            messages.success(request, "Request saved as a new revision for daemon delivery.")
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        return redirect(instance_return(request, instance_id))
    return render(request, "control/confirm.html", {"title": f"{action.replace('-', ' ').title()}: {instance.name}",
                  "destructive": action == "retire",
                  "cancel_url": instance_return(request, instance_id),
                  "description": "This saves a new bundle for daemon synchronization. Stop, restart and configuration changes disconnect active clients when applied. Retiring permanently reserves the instance ID.", "button": "Confirm request"})


@permitted(admin=True)
@require_POST
def download_bundle(request, instance_id):
    instance = get_object_or_404(Instance, pk=instance_id)
    bundle = instance.bundles.first()
    files = bundles.inspect(bundle)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in {**files, "manifest.json": bundles.manifest_json(bundle)}.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100600 << 16
            archive.writestr(info, content)
    services.audit(request.user, "bundle.exported", f"{instance.id}:{bundle.revision}")
    response = HttpResponse(output.getvalue(), content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="instance-{instance.id}-r{bundle.revision}.zip"'
    return response


@login_required
def users(request):
    query = request.GET.get("q", "").strip()[:100]
    return render(request, "control/users.html", {"users": VPNUser.objects.prefetch_related('vpn_groups'), "q": query})


@permitted()
@require_POST
def users_delete(request):
    confirming = request.POST.get('action') == 'confirm'
    try:
        if confirming:
            ids = signing.loads(request.POST.get('selection', ''), salt='vpn-user-deletion', max_age=900)
        else:
            ids = request.POST.getlist('users')
        if not isinstance(ids, list) or not 1 <= len(ids) <= 200:
            raise ValueError()
        ids = sorted({str(UUID(value)) for value in ids})
    except (ValueError, TypeError, AttributeError, signing.BadSignature):
        messages.error(request, 'Select between 1 and 200 VPN users. If the confirmation expired, select the users again.')
        return redirect('users')
    selection = signing.dumps(ids, salt='vpn-user-deletion')
    if confirming:
        try:
            result = services.delete_vpn_users(request.user, ids)
        except PermissionDenied:
            raise
        except Exception:
            return render(request, 'control/users_delete.html', {
                'delete_failed': True, 'selection': selection,
            }, status=503)
        if not result['deleted']:
            messages.info(request, 'The selected VPN users have already been deleted.')
        else:
            text = f"Deleted {result['deleted']} VPN user(s). Certificate and audit history were retained."
            if result['revoked']:
                text += (f" {result['revoked']} device certificate(s) revoked in the database; CRL delivery is pending. "
                         'Check affected instances for confirmed application. Offline daemons may still use the previous configuration.')
            messages.success(request, text)
        return redirect('users')
    selected = VPNUser.all_objects.filter(pk__in=ids).prefetch_related('vpn_groups')
    if not selected.exists():
        messages.info(request, 'The selected VPN users have already been deleted.')
        return redirect('users')
    device_count = DeviceCertificate.objects.filter(user_id__in=ids, user__deleted_at__isnull=True, revoked_at__isnull=True).count()
    return render(request, 'control/users_delete.html', {
        'selected_users': selected, 'selection': selection, 'certificate_count': device_count,
    })


def resource_return(request, destination):
    filters = {}
    query = request.GET.get('q', '').strip()[:100]
    if query:
        filters['q'] = query
    if destination != 'groups' and request.GET.get('status') in ('enabled', 'disabled'):
        filters['status'] = request.GET['status']
    return reverse(destination) + ('?' + urlencode(filters) if filters else '')


@permitted()
@require_http_methods(["GET", "POST"])
def user_edit(request, user_id=None):
    user = get_object_or_404(VPNUser, pk=user_id) if user_id else None
    form = VPNUserForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        try:
            services.save_membership_form(request.user, form, "vpn-user")
        except ValidationError as exc:
            form.add_error(None, exc)
        else:
            messages.success(request, "VPN user saved. Lost grants revoke device certificates and queue updated CRLs.")
            return redirect(resource_return(request, 'users'))
    return render(request, "control/form.html", {"form": form, "title": "Edit VPN user" if user else "Create VPN user",
                  "cancel_url": resource_return(request, 'users'),
                  "subtitle": "VPN identities are separate from management accounts. Disabling a user revokes their device certificates."})


@login_required
def groups(request):
    return render(request, "control/groups.html", {"groups": VPNGroup.objects.prefetch_related("members", "instances")})


@permitted()
@require_http_methods(["GET", "POST"])
def group_edit(request, group_id=None):
    group = get_object_or_404(VPNGroup, pk=group_id) if group_id else None
    action = request.POST.get('action', 'save')
    data = request.POST.copy() if request.method == 'POST' else None
    if data is not None and action.startswith('add:'):
        _, user_id = action.split(':', 1)
        try:
            user_id = UUID(user_id)
        except ValueError:
            return HttpResponse('Invalid user identifier.', status=400)
        user = get_object_or_404(VPNUser, pk=user_id)
        selected = data.getlist('members')
        if str(user.pk) not in selected:
            selected.append(str(user.pk))
        data.setlist('members', selected)
    if data is not None and action == 'remove_selected':
        removed = set(data.getlist('remove_members'))
        data.setlist('members', [value for value in data.getlist('members') if value not in removed])
        data.setlist('remove_members', [])
    available_instances = Instance.objects.exclude(desired_state='deleted')
    if data is not None and action.startswith('add_instance:'):
        try:
            instance_id = UUID(action.split(':', 1)[1])
        except ValueError:
            return HttpResponse('Invalid instance identifier.', status=400)
        instance = get_object_or_404(available_instances, pk=instance_id)
        selected = data.getlist('instances')
        if str(instance.pk) not in selected:
            selected.append(str(instance.pk))
        data.setlist('instances', selected)
    if data is not None and action == 'remove_instances':
        removed = set(data.getlist('remove_instances'))
        data.setlist('instances', [value for value in data.getlist('instances') if value not in removed])
    form = VPNGroupForm(data, instance=group)
    if request.method == "POST" and action == 'save' and form.is_valid():
        try:
            services.save_membership_form(request.user, form, "vpn-group")
        except ValidationError as exc:
            form.add_error(None, exc)
        else:
            messages.success(request, "Group saved. Certificates losing their final grant have been revoked; delivery is pending.")
            return redirect(resource_return(request, 'groups'))
    selected_ids = []
    for value in form['members'].value() or []:
        try:
            selected_ids.append(UUID(str(value)))
        except ValueError:
            pass  # The bound form reports malformed submitted IDs on save.
    members = VPNUser.objects.filter(pk__in=selected_ids)
    member_filter = request.POST.get('member_filter', '').strip()[:100]
    user_search = request.POST.get('user_search', '').strip()[:100]
    visible_members = members.filter(Q(name__icontains=member_filter) | Q(email__icontains=member_filter))
    selected_removals = set(request.POST.getlist('remove_members')) if action != 'remove_selected' else set()
    selected_removals &= {str(value) for value in selected_ids}
    visible_ids = {str(user.pk) for user in visible_members}
    candidates = VPNUser.objects.none()
    if user_search:
        candidates = VPNUser.objects.exclude(pk__in=selected_ids).filter(
            Q(name__icontains=user_search) | Q(email__icontains=user_search))[:50]
    instance_ids = []
    for value in form['instances'].value() or []:
        try:
            instance_ids.append(UUID(str(value)))
        except ValueError:
            pass  # Keep malformed values bound for normal form validation.
    instances = available_instances.filter(pk__in=instance_ids)
    instance_filter = request.POST.get('instance_filter', '').strip()[:100]
    instance_search = request.POST.get('instance_search', '').strip()[:100]
    visible_instances = instances.filter(name__icontains=instance_filter)
    visible_instance_ids = {str(instance.pk) for instance in visible_instances}
    selected_instance_removals = set(request.POST.getlist('remove_instances')) if action != 'remove_instances' else set()
    selected_instance_removals &= {str(value) for value in instance_ids}
    instance_candidates = available_instances.none()
    if instance_search:
        instance_candidates = available_instances.exclude(pk__in=instance_ids).filter(name__icontains=instance_search)[:50]
    return render(request, "control/group_form.html", {
        "form": form, "title": "Edit group" if group else "Create group",
        "group": group, "cancel_url": resource_return(request, 'groups'),
        "members": visible_members, "member_count": members.count(),
        "all_members": members, "visible_member_ids": visible_ids,
        "member_filter": member_filter, "user_search": user_search, "candidates": candidates,
        "selected_removals": selected_removals,
        "hidden_removals": selected_removals - visible_ids,
        "add_open": action == 'search' or action.startswith('add:'),
        "instances": visible_instances, "all_instances": instances, "instance_count": instances.count(),
        "visible_instance_ids": visible_instance_ids, "instance_filter": instance_filter,
        "instance_search": instance_search, "instance_candidates": instance_candidates,
        "selected_instance_removals": selected_instance_removals,
        "hidden_instance_removals": selected_instance_removals - visible_instance_ids,
        "add_instance_open": action == 'search_instances' or action.startswith('add_instance:'),
    })


@permitted()
@require_http_methods(['GET', 'POST'])
def group_delete(request, group_id):
    if request.method == 'POST':
        try:
            result = services.delete_group(request.user, group_id)
        except Exception as exc:
            # Crypto/DB errors may contain private material; never render their text.
            from django.core.exceptions import PermissionDenied
            if isinstance(exc, PermissionDenied):
                raise
            return render(request, 'control/group_delete.html', {
                'delete_failed': True, 'group_id': group_id,
            }, status=503)
        if result is None:
            messages.info(request, 'This group has already been deleted.')
        elif result['revoked']:
            messages.success(request, f"Group deleted. {result['revoked']} device certificate(s) revoked in the database. "
                             'CRL delivery is pending; check the affected instances for confirmed application. '
                             'Offline daemons can continue accepting the previous configuration until delivery succeeds.')
        else:
            messages.success(request, 'Group deleted. Users and instances were retained; no additional certificates required revocation.')
        return redirect('groups')
    group = VPNGroup.objects.filter(pk=group_id).first()
    if group is None:
        messages.info(request, 'This group has already been deleted.')
        return redirect('groups')
    return render(request, 'control/group_delete.html', {'group': group, **services.group_deletion_impact(group)})


@permitted()
@require_POST
def device_issue(request, instance_id):
    form = DeviceForm(request.POST)
    if form.is_valid():
        try:
            device, profile = services.issue_profile(request.user, instance_id, form.cleaned_data["user"], form.cleaned_data["label"])
            response = HttpResponse(profile, content_type="application/x-openvpn-profile")
            response["Content-Disposition"] = f'attachment; filename="device-{device.id}.ovpn"'
            return response
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
    else:
        messages.error(request, "Select an enabled user and provide a device label.")
    return redirect("instance", instance_id=instance_id)


@permitted()
@require_POST
def device_revoke(request, device_id):
    device = get_object_or_404(DeviceCertificate, pk=device_id)
    services.revoke_device(request.user, device_id)
    messages.success(request, "Certificate revoked in the database. Updated CRL delivery to the daemon is pending.")
    return redirect("instance", instance_id=device.instance_id)


@login_required
def activity(request):
    from django.core.paginator import Paginator
    form = ActivityFilterForm(request.GET)
    events = AuditEvent.objects.none()
    options = QueryDict(mutable=True)
    if form.is_valid():
        events = AuditEvent.objects.all()
        if not request.user.is_superuser:
            events = events.exclude(action__startswith='updates.')
        for key, lookup in (('actor', 'actor_name__icontains'), ('resource', 'target__icontains'),
                            ('action', 'action__icontains'), ('date', 'created_at__date')):
            value = form.cleaned_data[key]
            if value:
                options[key] = str(value)
                events = events.filter(**{lookup: value})
    page = Paginator(events, 50).get_page(request.GET.get("page"))
    return render(request, "control/activity.html", {"page": page, "form": form, "options": options})


@permitted(admin=True)
def administration(request):
    from .models import Daemon
    from pathlib import Path
    import base64
    trust = Path('/run/ianitores/credentials/browser-ca.crt')
    return render(request, "control/administration.html", {"accounts": get_user_model().objects.prefetch_related("groups"),
                  "daemon": Daemon.objects.first(), "daemon_origin": settings.DAEMON_URL,
                  "daemon_ca": base64.b64encode(trust.read_bytes()).decode() if trust.exists() else '',
                  "db_driver": settings.DATABASES["default"]["ENGINE"].split(".")[-1]})


@permitted(admin=True)
@require_POST
@transaction.atomic
def daemon_register(request):
    from .daemon_services import register
    form = DaemonForm(request.POST)
    if form.is_valid():
        try:
            register(request.user, form.cleaned_data['name'], form.cleaned_data['origin'])
            return redirect('daemons')
        except ValidationError as exc:
            form.add_error(None, exc)
    return render(request, 'control/form.html', {'form': form, 'title': 'Register daemon'})


@permitted(admin=True)
def daemons(request):
    from .models import Daemon
    from pathlib import Path
    import base64
    trust = Path('/run/ianitores/credentials/browser-ca.crt')
    from .models import ManagedCredential
    from .credential_status import generation_summary
    browser = ManagedCredential.objects.filter(purpose='browser').select_related('desired').first()
    names = browser.desired.metadata['sans'] if browser and browser.desired else []
    assigned = Instance.objects.exclude(desired_state='deleted').only(
        'name', 'daemon_id', 'revision', 'applied_revision', 'observed_at')
    from .update_policy import attach
    nodes = Daemon.objects.select_related('update_policy', 'spot').defer('spot__inventory', 'spot__events').order_by('name').prefetch_related(
        Prefetch('instances', queryset=assigned, to_attr='assigned'))
    attach(nodes)
    identities = {c.owner_key: c for c in ManagedCredential.objects.filter(
        purpose='daemon', authority__scope='control').select_related('desired', 'active')}
    now = timezone.now()
    for node in nodes:
        node.contact, node.contact_style = dashboard.daemon_status(node, now)
        node.recent_contact = node.last_contact and 0 <= (now - node.last_contact).total_seconds() < 60
        if node.revoked:
            node.contact, node.contact_style = 'Registration revoked', 'status-off'
        identity = identities.get(str(node.pk))
        if identity:
            node.identity = generation_summary(identity.desired)
            node.authority_id = identity.authority_id
            node.verified_generation = identity.active.number if identity.active and identity.observed_at else None
        if node.contact_style == 'status-ok':
            node.applied = sum(not item.pending and item.observed_at is not None and
                               abs(now - item.observed_at) <= operational_status.FRESHNESS for item in node.assigned)
    return render(request, 'control/daemons.html', {'daemons': nodes,
        'form': DaemonForm(initial={'origin': settings.DAEMON_URL}),
        'management_origin': 'https://webapp:8443' if 'webapp' in names else settings.PUBLIC_URL,
        'daemon_ca': base64.b64encode(trust.read_bytes()).decode() if trust.exists() else ''})


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def daemon_action(request, daemon_id, action):
    from .models import Daemon
    from . import daemon_services
    daemon = get_object_or_404(Daemon, pk=daemon_id)
    if action not in ('revoke', 'replace', 'correct'):
        return HttpResponse(status=404)
    if action == 'revoke':
        if request.method == 'POST':
            daemon_services.revoke(request.user, daemon)
            messages.success(request, 'Registration revoked. Remote shutdown will be confirmed only after acknowledgment.')
            return redirect('daemons')
        return render(request, 'control/confirm.html', {'title': 'Revoke ' + daemon.name, 'destructive': True,
            'description': 'Stops delivery and requests durable remote shutdown. An unreachable daemon can keep running until contacted or fenced externally.', 'button': 'Revoke daemon'})
    form = DaemonForm(request.POST or None, initial={'name': daemon.name, 'origin': daemon.origin})
    if action == 'correct':
        form.fields.pop('externally_fenced')
    if request.method == 'POST' and form.is_valid():
        try:
            if action == 'replace':
                daemon_services.register(request.user, form.cleaned_data['name'], form.cleaned_data['origin'],
                    replaces=daemon, externally_fenced=form.cleaned_data['externally_fenced'])
            else:
                daemon_services.correct_unissued(request.user, daemon, form.cleaned_data['name'], form.cleaned_data['origin'])
            return redirect('daemons')
        except ValidationError as exc:
            form.add_error(None, exc)
    return render(request, 'control/form.html', {'form': form, 'title': action.title() + ' daemon',
        'subtitle': 'Replacement retains the old registration and history. Retire old instances, then recreate instances and profiles on the new host.' if action == 'replace' else 'Only an unissued registration can be corrected.'})


@permitted(admin=True)
@require_http_methods(["GET", "POST"])
def account_edit(request, account_id=None):
    account = get_object_or_404(get_user_model(), pk=account_id) if account_id else None
    role = "admin" if account and account.is_superuser else "operator" if account and account.groups.filter(name="Operators").exists() else "viewer"
    form = AccountForm(request.POST or None, account=account, initial={"username": account.username if account else "", "role": role, "enabled": account.is_active if account else True})
    if request.method == "POST" and form.is_valid():
        try:
            services.save_account(request.user, form.cleaned_data, account_id)
            messages.success(request, "Management account saved.")
            return redirect(resource_return(request, 'administration'))
        except ValidationError as exc:
            form.add_error(None, exc)
    return render(request, "control/form.html", {"form": form, "title": "Edit account" if account else "Create management account",
                  "cancel_url": resource_return(request, 'administration'),
                  "subtitle": "Viewers can inspect. Operators manage VPN instances and identities. Administrators also manage accounts and export private server bundles."})
