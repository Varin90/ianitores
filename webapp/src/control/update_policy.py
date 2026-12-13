"""Administrator policy intent and durable, exclusive rollout grants."""
from datetime import datetime, timedelta
import hashlib
import json
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Max
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .auth import permitted
from .models import Daemon, DaemonUpdateState, UpdateGrant, UpdatePolicy
from .services import audit, lock


DEFAULTS = {'mode': 'check', 'interval_minutes': 360, 'timezone': 'UTC', 'weekdays': list(range(7)),
            'start': '03:00', 'duration_minutes': 60, 'jitter_minutes': 10, 'restart': 'required',
            'group': '', 'pause': None}


def fingerprint(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def effective(fleet, override):
    if override and override.settings is not None:
        return {**override.settings, 'revision': override.revision}
    return {**(fleet.settings if fleet else DEFAULTS),
            'revision': max(fleet.revision if fleet else 0, override.revision if override else 0)}


def desired(daemon):
    return effective(UpdatePolicy.objects.filter(pk='fleet').first(),
                     UpdatePolicy.objects.filter(daemon=daemon).first() if daemon else None)


class PolicyForm(forms.Form):
    windows = forms.JSONField(required=False, label='Multiple windows (optional JSON)',
                              help_text='1–16 objects: id, weekdays (Monday 0–Sunday 6), start (HH:MM), duration_minutes. Overrides the single window. Select Always after changes.')
    expected = forms.IntegerField(widget=forms.HiddenInput, min_value=0)
    inherit = forms.BooleanField(required=False, label='Use fleet defaults',
                                 help_text='When selected, saving removes the entire host override.')
    mode = forms.ChoiceField(choices=[('check', 'Check only'), ('security', 'Security only'),
                                      ('stable', 'All stable updates')])
    interval_minutes = forms.IntegerField(min_value=15, max_value=1440, label='Check interval (minutes)')
    timezone = forms.CharField(max_length=64, label='IANA time zone', help_text='For example, Europe/Berlin.')
    weekdays = forms.CharField(label='Window start days', help_text='Comma-separated numbers, Monday 1 to Sunday 7.')
    start = forms.RegexField(r'\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\Z', label='Local start (HH:MM)')
    duration_minutes = forms.IntegerField(min_value=5, max_value=1440, label='Window duration (minutes)')
    jitter_minutes = forms.IntegerField(min_value=0, max_value=60, label='Maximum stagger (minutes)')
    restart = forms.ChoiceField(choices=[('required', 'When required'), ('always', 'Always after changes'),
                                         ('next-window', 'Next window'), ('manual', 'Manual')])
    group = forms.RegexField(r'\A[a-z0-9_-]{1,48}\Z', required=False, label='Coordination group',
                             help_text='Blank for autonomous operation. Grouped hosts need a live grant to start.')
    pause = forms.CharField(required=False, max_length=40, label='Pause installations and restarts',
                            help_text='Blank to resume, indefinite, or a UTC timestamp such as 2027-01-15T12:00Z.')

    def __init__(self, *args, fleet=False, **kwargs):
        super().__init__(*args, **kwargs)
        if fleet:
            del self.fields['inherit']

    def clean_timezone(self):
        name = self.cleaned_data['timezone']
        try:
            ZoneInfo(name)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValidationError('Unknown time zone.') from None
        return name

    def clean_weekdays(self):
        days = {value.strip() for value in self.cleaned_data['weekdays'].split(',')}
        if not days <= set('1234567'):
            raise ValidationError('Use days 1 through 7.')
        return sorted(int(day) - 1 for day in days)

    def clean_pause(self):
        value = self.cleaned_data['pause']
        if not value or value == 'indefinite':
            return value or None
        try:
            until = datetime.fromisoformat(value)
            if until.utcoffset() != timedelta(0):
                raise ValueError
        except ValueError:
            raise ValidationError('Provide indefinite or a UTC timestamp ending in Z.') from None
        return until.isoformat()

    def clean(self):
        data = super().clean()
        windows = data.get('windows')
        if windows is not None:
            occupied, ids = set(), set()
            try:
                if not isinstance(windows, list) or not 1 <= len(windows) <= 16 or data.get('restart') != 'always':
                    raise ValueError
                for item in windows:
                    if not isinstance(item, dict) or set(item) != {'id', 'weekdays', 'start', 'duration_minutes'}:
                        raise ValueError
                    ident, days, duration = item['id'], item['weekdays'], item['duration_minutes']
                    if (not re.fullmatch('[a-z0-9_-]{1,32}', ident) or ident in ids
                            or not re.fullmatch('(?:[01][0-9]|2[0-3]):[0-5][0-9]', item['start'])
                            or type(duration) is not int or not 5 <= duration <= 1440
                            or duration <= data.get('jitter_minutes', 0)
                            or not days or days != sorted(set(days))):
                        raise ValueError
                    ids.add(ident)
                    h, m = map(int, item['start'].split(':'))
                    for day in days:
                        if type(day) is not int or day not in range(7):
                            raise ValueError
                        start = day * 1440 + h * 60 + m
                        minutes = {i % 10080 for i in range(start, start + duration)}
                        if occupied & minutes:
                            raise ValueError
                        occupied.update(minutes)
            except (TypeError, ValueError):
                self.add_error('windows', 'Use distinct non-overlapping windows and Always after changes.')
        if data.get('jitter_minutes', 0) >= data.get('duration_minutes', 1440):
            self.add_error('jitter_minutes', 'Stagger must be shorter than the window.')
        return data


@transaction.atomic
def save(actor, daemon, form):
    if not actor.is_active or not actor.is_superuser:
        raise PermissionDenied
    lock()
    if daemon and not Daemon.objects.filter(pk=daemon.pk, revoked=False).exists():
        raise ValidationError('Registration is no longer active.')
    current = desired(daemon)
    if not form.is_valid() or current['revision'] != form.cleaned_data['expected']:
        raise ValidationError('Policy changed. Reload before saving.')
    data = form.cleaned_data
    settings = None if daemon and data.get('inherit') else {k: data[k] for k in DEFAULTS}
    if settings and data.get('windows'):
        settings['windows'] = data['windows']
    revision = (UpdatePolicy.objects.aggregate(n=Max('revision'))['n'] or 0) + 1
    scope = str(daemon.pk) if daemon else 'fleet'
    UpdatePolicy.objects.update_or_create(scope=scope, defaults={
        'daemon': daemon, 'settings': settings, 'revision': revision})
    channels = DaemonUpdateState.objects.exclude(error='unsupported_peer')
    if daemon:
        channels = channels.filter(daemon=daemon)
    channels.update(next_poll=None)
    audit(actor, 'updates.policy', f'{scope} revision {revision}')


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def edit(request, daemon_id=None):
    node = get_object_or_404(Daemon, pk=daemon_id, revoked=False) if daemon_id else None
    policy = desired(node)
    initial = {**policy, 'expected': policy['revision'],
               'weekdays': ', '.join(str(d + 1) for d in policy['weekdays']),
               'inherit': bool(node and not UpdatePolicy.objects.filter(daemon=node, settings__isnull=False).exists())}
    form = PolicyForm(request.POST if request.method == 'POST' else None, initial=initial, fleet=node is None)
    if request.method == 'POST' and form.is_valid():
        try:
            save(request.user, node, form)
        except ValidationError as error:
            form.add_error(None, error)
        else:
            messages.success(request, 'Desired policy saved. Daemons keep their last acknowledged policy until delivery.')
            return redirect('daemons')
    return render(request, 'control/form.html', {'form': form, 'cancel_url': reverse('daemons'),
        'title': f'Update policy: {node.name}' if node else 'Fleet update defaults',
        'subtitle': 'Compatible daemons receive this schedule automatically. Package changes restart all managed '
                    'services and may disconnect VPN clients. An offline daemon cannot receive a new pause.'})


def attach(nodes):
    fleet = UpdatePolicy.objects.filter(pk='fleet').first()
    for node in nodes:
        row = getattr(node, 'update_policy', None)
        policy = effective(fleet, row)
        node.desired_update = policy
        node.policy_pending = not (row and row.acknowledged == policy['revision']
                                   and row.acknowledged_hash == fingerprint(policy))
        if row and row.next_window and not node.policy_pending:
            node.window_local = row.next_window.astimezone(ZoneInfo(policy['timezone'])).isoformat()


@transaction.atomic
def acknowledge(daemon_id, generation, revision, digest, ceiling, next_window):
    lock()
    node = Daemon.objects.get(pk=daemon_id, revoked=False, provisioned=True, generation=generation)
    policy = desired(node)
    if (revision != policy['revision'] or digest != fingerprint(policy)
            or ceiling not in ('off', 'check', 'security', 'stable')
            or (next_window and next_window.utcoffset() != timedelta(0))):
        raise ValidationError('Unexpected policy acknowledgement.')
    UpdatePolicy.objects.update_or_create(scope=str(node.pk), defaults={'daemon': node,
        'acknowledged': revision, 'acknowledged_hash': digest, 'ceiling': ceiling, 'next_window': next_window})


@transaction.atomic
def issue_grant(daemon_id, generation, revision, job):
    lock()
    node = Daemon.objects.get(pk=daemon_id, revoked=False, provisioned=True, generation=generation)
    policy = desired(node)
    group, at = policy['group'], timezone.now()
    row = getattr(node, 'update_policy', None)
    if (not group or revision != policy['revision'] or not row or row.acknowledged != revision
            or row.acknowledged_hash != fingerprint(policy) or policy['mode'] not in ('security', 'stable')
            or row.ceiling not in ('security', 'stable') or (policy['mode'] == 'stable' and row.ceiling != 'stable')
            or policy['pause'] == 'indefinite' or (policy['pause'] and datetime.fromisoformat(policy['pause']) > at)):
        raise ValidationError('Policy does not permit a grant.')
    grant = UpdateGrant.objects.filter(pk=job).first()
    if grant:
        if (grant.daemon_id != node.pk or grant.active_group != group or grant.expires <= at
                or grant.generation != generation or grant.revision != revision):
            raise ValidationError('Grant replay rejected.')
    else:
        if (UpdateGrant.objects.filter(active_group=group).exists()
                or UpdateGrant.objects.filter(daemon=node, released=None).exists()):
            raise ValidationError('Previous maintenance is unconfirmed.')
        grant = UpdateGrant.objects.create(job=job, daemon=node, revision=revision, generation=generation,
                                          group=group, active_group=group, expires=at + timedelta(minutes=2))
    return {'daemon': str(node.pk), 'generation': generation, 'group': group, 'revision': revision,
            'job': str(grant.job), 'expires': grant.expires.isoformat()}


@transaction.atomic
def release_grant(daemon_id, job, *, verified=False, recovery_actor=None):
    lock()
    grant = UpdateGrant.objects.get(pk=job, daemon_id=daemon_id, released=None)
    if not verified:
        if not recovery_actor or not recovery_actor.is_active or not recovery_actor.is_superuser:
            raise PermissionDenied
        audit(recovery_actor, 'updates.grant-recovery', job)
    grant.active_group, grant.released = None, timezone.now()
    grant.save(update_fields=['active_group', 'released'])
