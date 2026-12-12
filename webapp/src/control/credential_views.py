from django.contrib import messages
from uuid import uuid4
from django.core.exceptions import ValidationError
from django.db.models import Prefetch
from django.shortcuts import get_object_or_404, redirect, render
from django.http import HttpResponse, Http404
from django.urls import reverse
from django.views.decorators.http import require_http_methods

from .auth import permitted
from .credential_forms import CAPolicyForm, CredentialActionForm
from .credential_inventory import configure
from .credential_policy import POLICY_FIELDS
from .models import CertificateAuthority, ManagedCredential, CredentialGeneration, CredentialJob, Instance
from .credential_status import credential_summary, generation_summary, actions_for
from .credential_lifecycle import ACTIONS, OPEN_STATES, request_action, control_job, audit


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def peer_tokens(request):
    from .models import Daemon, SecretOperation
    from .peer_tokens import rotate
    if request.method == 'POST':
        try:
            rotate(request.user, request.POST.get('daemon'), int(request.POST.get('overlap', '3600')))
            messages.success(request, 'Token rotation staged; activation awaits authenticated confirmation.')
            return redirect('peer-tokens')
        except (ValidationError, ValueError, Daemon.DoesNotExist):
            messages.error(request, 'Rotation unavailable. Check pending delivery, overlap and daemon ownership.')
    return render(request, 'control/peer_tokens.html', {
        'daemons': Daemon.objects.filter(provisioned=True, revoked=False).select_related('token_rotation'),
        'operations': SecretOperation.objects.order_by('kind')})


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def browser_source(request):
    from .credential_forms import BrowserSourceForm
    from .browser_source import select_source
    from .models import BrowserCertificateSource, CertificateAuthority
    source = BrowserCertificateSource.objects.filter(pk=1).first()
    initial = {k: getattr(source, k) for k in ('mode', 'certificate_path', 'key_path')} if source else {'mode': 'internal'}
    form = BrowserSourceForm(request.POST if request.method == 'POST' else None,
                             request.FILES if request.method == 'POST' else None, initial=initial)
    if request.method == 'POST' and form.is_valid():
        try:
            data = form.cleaned_data
            select_source(request.user, data['mode'],
                bundle=data['bundle'].read(256 * 1024 + 1) if data.get('bundle') else b'',
                key=data['private_key'].read(256 * 1024 + 1) if data.get('private_key') else b'',
                certificate_path=data['certificate_path'], key_path=data['key_path'])
            messages.success(request, 'HTTPS source saved. Complete browser trust confirmation and verified rollout in CA Management.')
            return redirect('ca-detail', authority_id=CertificateAuthority.objects.get(scope='browser').pk)
        except ValidationError as exc:
            form.add_error(None, ' '.join(exc.messages))
        except Exception:
            form.add_error(None, 'HTTPS import failed. The saved certificate remains available; check input and database availability.')
    credential = CertificateAuthority.objects.get(scope='browser').credentials.filter(purpose='browser').select_related('active', 'desired').first()
    return render(request, 'control/browser_source.html', {'form': form, 'source': source, 'credential': credential,
                  'current': generation_summary(credential.desired) if credential else None})


@permitted(admin=True)
@require_http_methods(['GET'])
def authorities(request):
    items = []
    jobs = CredentialJob.objects.filter(state__in=OPEN_STATES).only('credential_id', 'state')
    inventory = ManagedCredential.objects.select_related('desired', 'active', 'renewal').prefetch_related(
        Prefetch('jobs', queryset=jobs, to_attr='open_jobs')).order_by('purpose', 'owner_key')
    authorities = CertificateAuthority.objects.select_related('policy', 'instance').prefetch_related(
        Prefetch('credentials', queryset=inventory)).order_by('scope', 'owner_key')
    for authority in authorities:
        credentials = [credential_summary(c, compact=True) for c in authority.credentials.all()]
        items.append({'authority': authority, 'credentials': credentials,
                      'root': next((c for c in credentials if c['purpose'] == 'ca'), None),
                      'pending': sum(c['pending'] for c in credentials)})
    return render(request, 'control/authorities.html', {'authorities': items})


@permitted(admin=True)
@require_http_methods(['GET'])
def authority_detail(request, authority_id):
    authority = get_object_or_404(CertificateAuthority.objects.select_related('policy', 'instance'), pk=authority_id)
    return render(request, 'control/authority_detail.html', {'authority': authority,
        'affected_instances': Instance.objects.filter(pk=authority.instance_id).select_related('daemon') if authority.instance_id else
            Instance.objects.exclude(desired_state='deleted').select_related('daemon'),
        'credentials': [credential_summary(c) for c in authority.credentials.select_related(
            'desired', 'active', 'renewal').order_by('purpose', 'owner_key')]})


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def credential_action(request, credential_id, action):
    if action not in ACTIONS:
        raise Http404
    credential = get_object_or_404(ManagedCredential.objects.select_related('authority__policy', 'desired'), pk=credential_id)
    if credential.desired is None:
        raise Http404
    form = CredentialActionForm(request.POST if request.method == 'POST' else None, initial={
        'request_id': uuid4(), 'expected_generation': credential.desired_id,
        'expected_policy': credential.authority.policy.revision})
    if request.method == 'POST' and form.is_valid():
        try:
            job = request_action(request.user, credential.pk, action, **{k: form.cleaned_data[k] for k in
                ('request_id', 'expected_generation', 'expected_policy', 'reason')})
            messages.success(request, 'Action recorded. Runtime delivery/trust remains unconfirmed until acknowledged.')
            return redirect('ca-detail', authority_id=credential.authority_id)
        except ValidationError as exc:
            form.add_error(None, ' '.join(exc.messages))
        except Exception:
            # Crypto/DB exception bodies may contain private material.
            form.add_error(None, 'The operation could not be staged. Check credential integrity and database availability.')
    labels = dict(actions_for(credential))
    return render(request, 'control/credential_action.html', {'credential': credential_summary(credential),
        'authority': credential.authority, 'form': form, 'title': labels.get(action, action.replace('-', ' ').title()),
        'security_action': action in ('revoke', 'retire', 'compromise'), 'emergency': action == 'compromise'})


@permitted(admin=True)
@require_http_methods(['POST'])
def lifecycle_job_action(request, job_id, action):
    job = get_object_or_404(CredentialJob.objects.select_related('credential'), pk=job_id)
    try:
        control_job(request.user, job.pk, action, fingerprint=request.POST.get('fingerprint'),
                    daemon_id=request.POST.get('daemon_id'), origin=request.POST.get('origin'))
        messages.success(request, 'Job request saved; no unconfirmed runtime activation is assumed.')
    except ValidationError as exc:
        messages.error(request, ' '.join(exc.messages))
    return redirect('ca-detail', authority_id=job.credential.authority_id)


@permitted(admin=True)
@require_http_methods(['GET'])
def public_download(request, generation_id, kind):
    generation = get_object_or_404(CredentialGeneration.objects.select_related('credential'), pk=generation_id)
    if kind not in ('certificate', 'chain', 'crl') or (kind == 'crl') != (generation.credential.purpose == 'crl'):
        raise Http404
    blocks, seen = [], set()
    current = generation
    while current is not None:
        if current.pk in seen or len(seen) >= 16:
            return HttpResponse('Invalid issuer history.', status=409)
        seen.add(current.pk)
        blocks.append(current.public_pem.strip())
        current = current.issuer if kind == 'chain' else None
    audit(request.user, 'public.download', generation.pk)
    response = HttpResponse('\n'.join(blocks) + '\n', content_type='application/x-pem-file')
    response['Content-Disposition'] = f'attachment; filename="credential-{generation.pk}-{kind}.pem"'
    response['Cache-Control'] = 'no-store'
    response['X-Content-Type-Options'] = 'nosniff'
    return response


@permitted(admin=True)
@require_http_methods(['GET', 'POST'])
def authority_configure(request, authority_id):
    authority = get_object_or_404(CertificateAuthority.objects.select_related('policy'), pk=authority_id)
    form = CAPolicyForm(request.POST if request.method == 'POST' else None, authority=authority)
    if request.method == 'POST' and form.is_valid():
        try:
            configure(request.user, authority.pk, {f: form.cleaned_data[f] for f in POLICY_FIELDS},
                      form.cleaned_data['expected_revision'])
            messages.success(request, 'CA policy saved. Existing signed credentials and deadlines are unchanged.')
            return redirect('ca-management')
        except ValidationError as exc:
            form.add_error(None, ' '.join(exc.messages))
    return render(request, 'control/form.html', {'form': form, 'title': 'Configure CA policy',
        'cancel_url': reverse('ca-detail', args=[authority.pk]),
        'subtitle': 'Validity applies to subsequent issuance. Renewal uses staged trust and verified runtime delivery.'})
