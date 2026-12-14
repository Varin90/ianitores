"""Administrator-only software maintenance. Browser requests never contact daemons."""
from datetime import datetime
import json

from django import forms
from django.contrib import messages
from django.core import signing
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from . import update_policy as policy
from . import update_sync
from .auth import permitted
from .models import Daemon, UpdatePolicy
from .services import audit, lock


class Window(forms.Form):
    id = forms.RegexField(r'\A[a-z0-9_-]{1,32}\Z', label='Window name',
                          help_text='Lowercase letters, digits, hyphens or underscores.')
    weekdays = forms.MultipleChoiceField(choices=list(enumerate(
        ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'))),
        widget=forms.CheckboxSelectMultiple)
    start = forms.RegexField(r'\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\Z',
                             widget=forms.TimeInput(format='%H:%M', attrs={'type': 'time'}), label='Local start')
    duration_minutes = forms.IntegerField(min_value=5, max_value=1440, label='Duration (minutes)')

    def clean_weekdays(self):
        return sorted(set(map(int, self.cleaned_data['weekdays'])))


Windows = forms.formset_factory(Window, extra=0, min_num=1, validate_min=True,
                                max_num=16, absolute_max=16, validate_max=True, can_delete=True)


def window_list(current):
    return current.get('windows') or [dict(id='daily', **{k: current[k] for k in
                                                           ('weekdays', 'start', 'duration_minutes')})]


def fields(current, windows):
    first = windows[0]
    return dict(expected=current['revision'], restart='always', windows=json.dumps(windows),
                weekdays=','.join(str(d + 1) for d in first['weekdays']),
                start=first['start'], duration_minutes=first['duration_minutes'])


def baseline(windows):
    values = {}
    for i, row in enumerate(windows):
        prefix = f'window-{i}-'
        values.update({prefix + key: str(row[key]) for key in ('id', 'start', 'duration_minutes')})
        values[prefix + 'DELETE'] = False
        values.update({prefix + f'weekdays@{day}': day in row['weekdays'] for day in range(7)})
    return dict(count=len(windows), values=values)


def binding(node):
    row = getattr(node, 'spot', None)
    data = row.summary.get('data', {}) if row else {}
    return dict(node=str(node.pk), generation=node.generation, boot=str(node.boot_id),
                enrollment=str(node.enrollment_id),
                revision=node.desired_update['revision'], cursor=row.cursor if row else None,
                plan=data.get('plan'), debt=data.get('debt'), slot=data.get('slot'))


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def edit(request, daemon_id=None):
    node = get_object_or_404(Daemon.objects.select_related('spot', 'update_policy'),
                             pk=daemon_id) if daemon_id else None
    if node:
        policy.attach([node])
    current = node.desired_update if node else policy.desired(None)
    entries = window_list(current)
    window_baseline = baseline(entries)
    initial = {**current, **fields(current, entries),
               'inherit': bool(node and not UpdatePolicy.objects.filter(daemon=node, settings__isnull=False).exists())}
    post = request.POST.copy() if request.method == 'POST' else None
    windows = Windows(post, initial=entries, prefix='window')
    if post is not None:
        selected = []
        if windows.is_valid():
            selected = [{k: entry[k] for k in Window.base_fields} for entry in windows.cleaned_data
                        if entry and not entry.get('DELETE')]
            if selected:
                entries = selected
        computed = fields(current, entries)
        computed.pop('expected')
        post.update(computed)
    form = policy.PolicyForm(post, initial=initial, fleet=node is None)
    if post is not None:
        form.is_valid()
        if post.get('confirm') != 'yes':
            form.add_error(None, 'Confirm the schedule and service restart impact.')
        if not windows.is_valid() or not selected:
            form.add_error(None, 'Provide 1–16 valid windows. Check the highlighted fields.')
        if form.is_valid():
            try:
                policy.save(request.user, node, form)
            except ValidationError as error:
                form.add_error(None, error)
            else:
                messages.success(request, 'Policy saved. Offline daemons keep their previous policy until delivery.')
                return redirect('daemon-updates', node.pk) if node else redirect('daemons')
        audit(request.user, 'updates.policy-rejected', daemon_id or 'fleet')
    context = dict(form=form, windows=windows, window_baseline=window_baseline, node=node, current=current,
                   settings_fields=[f for f in form.visible_fields() if f.name not in
                                    ('weekdays', 'start', 'duration_minutes')])
    if node:
        row = getattr(node, 'spot', None)
        data = row.summary.get('data', {}) if row else {}
        pause = current['pause']
        context.update(row=row, data=data, ticket=signing.dumps(binding(node), salt='spot.action'),
            paused=pause == 'indefinite' or (pause and datetime.fromisoformat(pause) > timezone.now()),
            mutable=node.software.get('ready') and data['batches'] and data['lifecycle']
                    and not data['paused'] and not data['repair'] and current['mode'] != 'check'
                    and data['ceiling'] in (current['mode'], 'stable'),
            jobs=node.update_jobs.order_by('-created').prefetch_related('changes', 'history')[:50])
    return render(request, 'control/updates.html', context)


@transaction.atomic
def submit(actor, daemon_id, post):
    lock()
    node = Daemon.objects.select_related('spot', 'update_policy').get(pk=daemon_id, revoked=False)
    policy.attach([node])
    ticket = signing.loads(post.get('ticket', ''), salt='spot.action', max_age=300)
    action = post.get('action')
    if ticket != binding(node) or (action != 'check' and post.get('confirm') != 'yes'):
        raise ValueError
    if action in ('pause', 'resume'):
        current = node.desired_update
        form = policy.PolicyForm({**current, **fields(current, window_list(current)),
                                  'pause': 'indefinite' if action == 'pause' else ''})
        policy.save(actor, node, form)
        audit(actor, 'updates.' + action, node.pk)
        return 'Host override saved. The change takes effect after acknowledgement.'
    if not node.software.get('ready') or action not in ('check', 'install', 'restart-daemon'):
        raise ValueError
    update_sync.enqueue(actor, daemon_id, action, ticket['revision'], confirmed=action != 'check',
                        outside_window=action != 'check' and post.get('outside') == 'yes',
                        plan_digest=ticket['plan'] if action == 'install' else None)
    return 'Request queued. Refresh for the daemon’s result.'


@permitted(admin=True)
@require_POST
def action(request, daemon_id):
    try:
        message = submit(request.user, daemon_id, request.POST)
    except (ValueError, signing.BadSignature, ObjectDoesNotExist, ValidationError):
        audit(request.user, 'updates.request-rejected', daemon_id)
        messages.error(request, 'Request rejected. Review confirmation, window, policy and current daemon state.')
    else:
        messages.success(request, message)
    return redirect('daemon-updates', daemon_id)
