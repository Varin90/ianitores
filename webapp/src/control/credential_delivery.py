"""Persisted trust/switch/retire phases; every network step runs outside DB locks."""
from datetime import datetime
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from . import credential_runtime as runtime
from .credential_inventory import record, inventory_instance
from .credential_lifecycle import OPEN_STATES, audit, identity_allowed
from .credential_signing import crl as sign_crl
from .crypto import decrypt, encrypt
from .models import (CertificateAuthority, ControlLock, CredentialGeneration, CredentialJob,
                     CredentialParticipant, CredentialRollout, Daemon, DeviceCertificate, Instance)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def fingerprint(pem):
    return x509.load_pem_x509_certificate(pem.encode()).fingerprint(hashes.SHA256()).hex()


def _lock():
    ControlLock.objects.select_for_update().get(pk=1)


def _family(job):
    return [job, *job.children.select_related('credential__authority', 'target', 'base').all()]


def _ca_generation(pem, authority):
    return CredentialGeneration.objects.get(credential__authority=authority, credential__purpose='ca',
                                             metadata__fingerprint_sha256=fingerprint(pem))


def crls_for(authority, trust, *, force=False, allowed=()):
    values = []
    revoked = list(CredentialGeneration.objects.filter(credential__authority=authority, revoked_at__isnull=False)
                   .exclude(credential__purpose__in=('ca', 'crl')))
    # A terminal daemon is blocked locally immediately. Deliver its stop through
    # authenticated TLS before its server serial enters the shared control CRL.
    revoked = [g for g in revoked if g.credential.purpose != 'daemon' or Daemon.objects.filter(
        pk=g.credential.owner_key, shutdown_confirmed=True).exists() or Daemon.objects.filter(
        pk=g.credential.owner_key, externally_fenced=True).exists() or g.revocation_reason == 'superseded']
    for certificate in x509.load_pem_x509_certificates(trust.encode()):
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        issuer = _ca_generation(pem, authority)
        candidates = CredentialGeneration.objects.filter(credential__authority=authority, credential__purpose='crl').order_by('-number')
        existing = None
        for generation in candidates:
            if generation.state == 'staged' and generation.pk not in allowed and generation.credential.desired_id != generation.pk:
                continue
            value = x509.load_pem_x509_crl(generation.public_pem.encode())
            if value.issuer == certificate.subject and value.is_signature_valid(certificate.public_key()):
                existing = generation
                break
        wanted = {g.metadata['serial'] for g in revoked}
        if (force or existing is None or not wanted.issubset(existing.metadata.get('revoked_serials', ())) or
                datetime.fromisoformat(existing.metadata['valid_until']) <= timezone.now()):
            pem = sign_crl(existing, issuer, authority.policy, revoked)
            owner = str(authority.instance_id) if authority.instance_id else authority.owner_key
            existing = record(authority, 'crl', owner, pem, issuer=issuer, select_desired=False, state='current')
        values.append(existing)
    return values


@transaction.atomic
def initialize_runtime():
    """First full control CRL and canonical TLS defaults after vault unlock."""
    _lock()
    credentials = runtime.load()
    authority = CertificateAuthority.objects.get(scope='control')
    credentials.setdefault('control_trust', credentials['control_ca']['ca_cert'])
    credentials.setdefault('browser_trust', credentials['browser_ca']['ca_cert'])
    import re
    for pem in re.findall(r'-----BEGIN X509 CRL-----[\s\S]*?-----END X509 CRL-----', credentials.get('control_crl', '')):
        value = x509.load_pem_x509_crl(pem.encode())
        for root in x509.load_pem_x509_certificates(credentials['control_trust'].encode()):
            if value.issuer == root.subject and value.is_signature_valid(root.public_key()):
                issuer = _ca_generation(root.public_bytes(serialization.Encoding.PEM).decode(), authority)
                record(authority, 'crl', authority.owner_key, pem + '\n', issuer=issuer,
                       select_desired=fingerprint(root.public_bytes(serialization.Encoding.PEM).decode()) == fingerprint(credentials['control_ca']['ca_cert']))
                break
    lists = crls_for(authority, credentials['control_trust'])
    credentials['control_crl'] = ''.join(g.public_pem for g in lists)
    ca = x509.load_pem_x509_certificate(credentials['control_ca']['ca_cert'].encode())
    current = next(g for g in lists if x509.load_pem_x509_crl(g.public_pem.encode()).is_signature_valid(ca.public_key()))
    record(authority, 'crl', authority.owner_key, current.public_pem, issuer=_ca_generation(credentials['control_ca']['ca_cert'], authority))
    runtime.save(credentials)
    return credentials


def _target_pair(job, purpose, owner=None):
    for item in _family(job):
        if item.credential.purpose == purpose and (owner is None or item.credential.owner_key == owner):
            return item.target
    return None


def _trust(job, phase):
    if job.action == 'import':
        rollout = job.rollout
        return runtime.combine([rollout.replacement_browser_trust] +
            ([] if phase == 'retire' or job.emergency else [rollout.previous_browser_trust]))
    if job.credential.purpose != 'ca' or job.action == 'refresh-crl':
        return job.credential.authority.credentials.get(purpose='ca').desired.public_pem
    if job.action == 'retire':
        return job.base.public_pem
    return runtime.combine([job.target.public_pem] + ([] if phase == 'retire' or job.emergency else [job.base.public_pem]))


def _root_rollouts():
    return CredentialRollout.objects.filter(job__parent=None, job__state__in=OPEN_STATES).select_related(
        'job__credential__authority__policy', 'job__credential__authority__instance', 'job__base', 'job__target')


def _configure(job, rollout):
    """Write DB desired material before publishing files, so restart resumes it."""
    authority, phase = job.credential.authority, rollout.phase
    family = _family(job)
    if authority.scope in ('browser', 'control'):
        credentials = runtime.load()
        if job.action == 'import':
            credentials['browser_trust'] = _trust(job, phase)
            credentials['retiring_browser'] = {fingerprint(pem.public_bytes(serialization.Encoding.PEM).decode()): job.overlap_until.isoformat()
                for pem in x509.load_pem_x509_certificates(rollout.previous_browser_trust.encode())
                if fingerprint(pem.public_bytes(serialization.Encoding.PEM).decode()) != fingerprint(rollout.replacement_browser_trust)}
        if job.credential.purpose == 'ca' and job.action != 'refresh-crl':
            if job.action == 'retire':
                rollout.configured = True
                rollout.save()
                return
            credentials[authority.scope + '_trust'] = _trust(job, phase)
            credentials['retiring_' + authority.scope] = {fingerprint(job.base.public_pem): job.overlap_until.isoformat()}
            if phase in ('switch', 'retire') or job.emergency:
                credentials[authority.scope + '_ca'] = runtime.authority(job.target)
        for item in family:
            purpose = item.credential.purpose
            if purpose in ('browser', 'controller') and item.target and item.action != 'revoke':
                if phase in ('switch', 'retire') or (job.credential.purpose != 'ca' and job.action != 'import') or job.emergency:
                    credentials[purpose] = runtime.pair(item.target)
        control = CertificateAuthority.objects.get(scope='control')
        lists = crls_for(control, credentials.get('control_trust', credentials['control_ca']['ca_cert']),
                         allowed=[i.target_id for i in family if i.target_id])
        credentials['control_crl'] = ''.join(g.public_pem for g in lists)
        for item in family:
            if item.credential.purpose == 'crl' and (phase in ('switch', 'retire') or job.credential.purpose != 'ca' or job.action == 'refresh-crl'):
                current_ca = x509.load_pem_x509_certificate(credentials['control_ca']['ca_cert'].encode())
                item.target = next(g for g in lists if x509.load_pem_x509_crl(g.public_pem.encode()).is_signature_valid(current_ca.public_key()))
                item.save(update_fields=['target'])
        runtime.save(credentials)
    else:
        instance = Instance.objects.get(pk=authority.instance_id)
        if instance.desired_state == 'deleted':
            raise ValidationError('Retired instance cannot be reactivated')
        material = decrypt(instance.encrypted_pki)
        if job.action == 'retire':
            instance.desired_state = 'stopped'
        elif job.credential.purpose == 'ca':
            material['trust_ca'] = _trust(job, phase)
            if phase in ('switch', 'retire') or job.emergency:
                material.update(runtime.authority(job.target))
                server = _target_pair(job, 'vpn-server')
                material.update(server_cert=server.public_pem, server_key=runtime.pair(server)['key'])
        else:
            for item in family:
                if item.credential.purpose == 'vpn-server' and item.action != 'revoke':
                    material.update(server_cert=item.target.public_pem, server_key=runtime.pair(item.target)['key'])
        if phase in ('switch', 'retire') or job.credential.purpose != 'ca':
            for item in family:
                if item.credential.purpose == 'vpn-device' and item.action != 'revoke' and not job.emergency:
                    participant = item.participants.filter(consumer='device:' + item.credential.owner_key,
                        acknowledged_at__isnull=False, confirmed=item.target).first()
                    if not participant:
                        raise ValidationError('Client installation remains unconfirmed')
                    device = DeviceCertificate.objects.get(pk=item.credential.owner_key, revoked_at=None)
                    device.certificate, device.serial = item.target.public_pem, item.target.metadata['serial']
                    device.expires_at = datetime.fromisoformat(item.target.metadata['valid_until'])
                    device.save(update_fields=['certificate', 'serial', 'expires_at'])
        roots = material.get('trust_ca', material['ca_cert'])
        lists = crls_for(authority, roots, allowed=[i.target_id for i in family if i.target_id])
        material['trust_crl'] = ''.join(g.public_pem for g in lists)
        current_ca = x509.load_pem_x509_certificate(material['ca_cert'].encode())
        current = next(g for g in lists if x509.load_pem_x509_crl(g.public_pem.encode()).is_signature_valid(current_ca.public_key()))
        material['crl'], instance.crl_expires = current.public_pem, datetime.fromisoformat(current.metadata['valid_until'])
        for item in family:
            if item.credential.purpose == 'crl' and (phase in ('switch', 'retire') or job.credential.purpose != 'ca' or job.action == 'refresh-crl'):
                item.target = current
                item.save(update_fields=['target'])
        instance.certificate_expires = x509.load_pem_x509_certificate(material['server_cert'].encode()).not_valid_after_utc
        instance.encrypted_pki = encrypt(material)
        instance.revision += 1
        from .services import save_revision
        save_revision(instance)
        rollout.instance_revision = instance.revision
    rollout.configured = True
    rollout.save()


def _all_daemons(job, phase):
    return not job.participants.filter(consumer__startswith='daemon:').exclude(phase=phase, state='confirmed').exists()


def _clients_ready(job):
    if job.emergency:
        return True
    if job.credential.authority.scope == 'browser' and (job.credential.purpose == 'ca' or job.action == 'import') and job.action != 'refresh-crl':
        if not job.participants.filter(consumer='operator-browser-trust', state='installation-reported').exists():
            return False
    if job.action == 'retire':
        return job.credential.authority.scope != 'browser'
    for item in _family(job):
        if item.credential.purpose == 'vpn-device':
            if not item.participants.filter(consumer='device:' + item.credential.owner_key,
                    confirmed=item.target, acknowledged_at__isnull=False).exists():
                return False
    return True


def _commit_current(job):
    for item in _family(job):
        credential, target = item.credential, item.target
        if target is None or item.action in ('revoke', 'retire') or job.action == 'refresh-crl' and item.pk == job.pk:
            continue
        if job.emergency and credential.purpose == 'vpn-device':
            item.error_code = 'client_recovery_required'
            item.state = 'failed'
            item.save()
            continue
        if item.base_id and item.base_id != target.pk and item.base.credential.purpose not in ('ca', 'crl') and item.base.revoked_at is None:
            item.base.revoked_at, item.base.revocation_reason, item.base.state = timezone.now(), 'superseded', 'revoked'
            item.base.save(update_fields=['revoked_at', 'revocation_reason', 'state'])
        credential.desired = target
        credential.save(update_fields=['desired'])
        if item.base_id and item.base_id != target.pk and item.base.credential.purpose == 'ca' and item.base.state != 'revoked':
            item.base.state = 'retiring'
            item.base.save(update_fields=['state'])
        target.state = 'current'
        target.save(update_fields=['state'])


@transaction.atomic
def _advance_db(job_id):
    _lock()
    job = CredentialJob.objects.select_related('credential__authority__policy', 'credential__authority__instance', 'base', 'target').get(pk=job_id)
    rollout, _ = CredentialRollout.objects.get_or_create(job=job, defaults={'phase': 'trust' if job.credential.purpose == 'ca' and job.action != 'refresh-crl' else 'switch'})
    if job.state in ('cancelled', 'complete'):
        return
    if job.deadline and timezone.now() >= job.deadline and rollout.phase in ('trust', 'switch') and not job.emergency:
        job.state, job.error_code = 'failed', 'rollout_deadline'
        job.save()
        return
    for item in _family(job):
        if item.target and item.action not in ('revoke', 'retire'):
            if datetime.fromisoformat(item.target.metadata['valid_until']) <= timezone.now():
                job.state, job.error_code = 'failed', 'staged_expired'
                job.save()
                return
    if job.action == 'revoke' and job.credential.purpose == 'daemon':
        if not Daemon.objects.filter(pk=job.credential.owner_key, shutdown_confirmed=True).exists():
            return
    if not rollout.configured:
        if rollout.phase == 'switch' and not _clients_ready(job):
            job.error_code = 'trust_required'
            job.save(update_fields=['error_code'])
            return
        _configure(job, rollout)
        job.state, job.error_code = 'delivering', ''
        job.save()
    if not _all_daemons(job, rollout.phase):
        return
    if job.credential.authority.scope == 'instance':
        instance = Instance.objects.get(pk=job.credential.authority.instance_id)
        if instance.applied_revision != rollout.instance_revision or instance.observed_state not in ('running', 'stopped'):
            return
    if job.credential.authority.scope == 'browser' and rollout.phase in ('switch', 'retire'):
        if not job.participants.filter(consumer='webapp:https', phase=rollout.phase, state='confirmed').exists():
            return
    if job.action == 'retire':
        job.credential.active = None
        job.credential.save(update_fields=['active'])
        job.state, job.error_code, job.completed_at = 'complete', '', timezone.now()
        job.save()
        rollout.phase, rollout.configured = 'complete', False
        rollout.save()
        audit(None, 'rollout.retirement-confirmed', job.pk)
        return
    if rollout.phase == 'trust':
        if not _clients_ready(job):
            job.error_code = 'trust_required'
            job.save(update_fields=['error_code'])
            return
        rollout.phase = 'switch'
    elif rollout.phase == 'switch':
        _commit_current(job)
        rollout.phase = 'retire'
    else:
        for item in _family(job):
            if item.state == 'failed' and item.error_code == 'client_recovery_required':
                continue
            if item.target and item.action not in ('revoke', 'retire'):
                item.credential.active = item.target
                item.credential.observed_at = timezone.now()
                item.credential.save(update_fields=['active', 'observed_at'])
                if item.base_id != item.target_id and item.base and item.base.state == 'retiring':
                    item.base.state = 'retired'
                    item.base.save(update_fields=['state'])
            item.state, item.error_code, item.completed_at = 'complete', '', timezone.now()
            item.save()
            for participant in item.participants.all():
                shared = job.participants.filter(consumer=participant.consumer, state='confirmed').first()
                if shared and item.pk != job.pk:
                    participant.state, participant.phase, participant.confirmed = 'confirmed', shared.phase, item.target
                    participant.boot_id, participant.acknowledged_at = shared.boot_id, shared.acknowledged_at
                    participant.save()
        authority = job.credential.authority
        if job.action == 'compromise':
            authority.blocked_at, authority.blocked_reason = None, ''
            authority.save(update_fields=['blocked_at', 'blocked_reason'])
        audit(None, 'rollout.complete', job.pk)
        rollout.phase = 'complete'
    rollout.configured = False
    rollout.phase_revision += 1
    rollout.save()


@transaction.atomic
def recover_rollout(job_id, actor=None):
    """Explicit authenticated operator recovery, never an old-trust extension."""
    from datetime import timedelta
    from .credential_lifecycle import _stage
    _lock()
    job = CredentialJob.objects.select_related('credential__authority__policy', 'target', 'base').get(pk=job_id, parent=None)
    if job.action in ('retire', 'revoke') or job.credential.purpose == 'vpn-device' or job.state == 'complete':
        raise ValidationError('This security decision requires new identities or explicit client recovery.')
    identity_allowed(job.credential)
    family = _family(job)
    expired = any(item.target and datetime.fromisoformat(item.target.metadata['valid_until']) <= timezone.now() for item in family)
    if expired:
        if job.action == 'import':
            raise ValidationError('Supply a valid external replacement through explicit HTTPS source recovery.')
        root_target = None
        if job.credential.purpose == 'ca':
            root_target = _stage(job.base, rotate=True)
        for item in family:
            if item.credential.purpose == 'vpn-device':
                continue
            if item.pk == job.pk and root_target:
                item.target = root_target
            else:
                item.target = _stage(item.base, root_target or item.base.issuer,
                                     rotate=item.credential.purpose not in ('crl', 'ca'))
            item.save(update_fields=['target'])
        job.refresh_from_db()
    job.emergency, job.state, job.error_code = True, 'staged', ''
    job.deadline = timezone.now() + timedelta(seconds=job.credential.authority.policy.rollout_seconds)
    job.overlap_until = min(job.overlap_until or timezone.now(), timezone.now())
    job.save()
    rollout, _ = CredentialRollout.objects.get_or_create(job=job)
    rollout.phase, rollout.configured = 'switch', False
    rollout.phase_revision += 1
    rollout.save()
    audit(actor, 'rollout.recovery-with-replacement-trust-only', job.pk)
    return job


def prepare_startup():
    """Recover overdue local leaves using the same staged DB journal, before Apache."""
    from .credential_scheduler import check_credential
    from .browser_source import poll
    poll()
    from .models import ManagedCredential
    for credential in ManagedCredential.objects.filter(purpose__in=('browser', 'controller'), desired__isnull=False):
        check_credential(credential.pk)
    for job in CredentialJob.objects.filter(parent=None, credential__purpose__in=('browser', 'controller'), state__in=OPEN_STATES):
        _advance_db(job.pk)
    return runtime.load()


def advance_local():
    # Local work is bounded and independent of per-daemon network workers.
    jobs = list(CredentialJob.objects.filter(parent=None, state__in=OPEN_STATES).order_by('due_at').values_list('pk', flat=True)[:8])
    for job_id in jobs:
        try:
            _advance_db(job_id)
            rollout = CredentialRollout.objects.select_related('job__credential__authority').get(job_id=job_id)
            if rollout.configured and rollout.job.credential.authority.scope in ('browser', 'control'):
                credentials = runtime.load()
                if rollout.job.credential.authority.scope == 'browser' and (rollout.phase in ('switch', 'retire') or rollout.job.emergency):
                    if not rollout.job.participants.filter(consumer='webapp:https', phase=rollout.phase, state='confirmed').exists():
                        runtime.reload_browser(credentials)
                    runtime.verify_browser(credentials)
                    with transaction.atomic():
                        _lock()
                        CredentialParticipant.objects.filter(job_id=job_id, consumer='webapp:https').update(
                            state='confirmed', phase=rollout.phase, acknowledged_at=timezone.now(), confirmed=rollout.job.target)
                else:
                    runtime.export(settings.DATA_KEY, credentials)
                    runtime.client_context(credentials)
                    CredentialParticipant.objects.filter(job_id=job_id, consumer='webapp:controller').update(
                        state='confirmed', phase=rollout.phase, acknowledged_at=timezone.now(), confirmed=rollout.job.target)
            if rollout.phase == 'complete':
                runtime.prune()
        except Exception:
            CredentialJob.objects.filter(pk=job_id).update(error_code='activation_failed')


@transaction.atomic
def _pending_for(daemon_id):
    _lock()
    daemon = Daemon.objects.get(pk=daemon_id)
    if daemon.revoked or not daemon.provisioned:
        return None
    next_revision = daemon.credential_revision + 1
    if daemon.encrypted_credential_pending:
        pending = decrypt(daemon.encrypted_credential_pending)
        planned = CredentialRollout.objects.filter(job_id=pending['job']).first() if pending['job'] else None
        if pending['job'] and (not CredentialJob.objects.filter(pk=pending['job'], state__in=OPEN_STATES).exists() or
                planned and planned.phase_revision != pending.get('plan_revision')):
            next_revision = max(next_revision, pending['body']['credentials']['revision'] + 1)
            daemon.encrypted_credential_pending = None
        else:
            participant = CredentialParticipant.objects.filter(job_id=pending['job'], consumer='daemon:' + str(daemon.pk)).first() if pending['job'] else None
            if participant and participant.next_attempt and participant.next_attempt > timezone.now():
                return None
            pending['body']['boot_id'] = str(daemon.boot_id)
            return pending
    selected = None
    for rollout in _root_rollouts().filter(configured=True):
        if (rollout.job.credential.authority.scope == 'browser' and rollout.phase in ('switch', 'retire') and
                not rollout.job.participants.filter(consumer='webapp:https', phase=rollout.phase, state='confirmed').exists()):
            return None
        participant = rollout.job.participants.filter(consumer='daemon:' + str(daemon.pk)).first()
        if participant and (participant.phase != rollout.phase or participant.state != 'confirmed') and (participant.next_attempt is None or participant.next_attempt <= timezone.now()):
            selected = rollout
            break
    credentials = runtime.load()
    identity = decrypt(daemon.encrypted_identity)
    previous = identity.get('lifecycle')
    instances = dict(previous.get('instances', {})) if previous else {}
    retiring_control = list(previous.get('retiring_control', [])) if previous else []
    retiring_browser = list(previous.get('retiring_browser', [])) if previous else []
    deadline = previous.get('trust_deadline') if previous else None
    for active in _root_rollouts().filter(configured=True):
        current = active.job
        if current.action == 'import':
            retiring_browser = _import_retiring(current, active.phase)
            deadline = current.overlap_until.isoformat() if retiring_browser else deadline
            continue
        if current.credential.purpose != 'ca' or current.action in ('refresh-crl', 'retire'):
            continue
        trust = _trust(current, active.phase)
        included = {fingerprint(c.public_bytes(serialization.Encoding.PEM).decode()) for c in x509.load_pem_x509_certificates(trust.encode())}
        retiring = [fingerprint(current.base.public_pem)] if fingerprint(current.base.public_pem) in included and fingerprint(current.base.public_pem) != fingerprint(current.target.public_pem) else []
        scope = current.credential.authority.scope
        if scope == 'control':
            retiring_control = retiring
            deadline = current.overlap_until.isoformat() if retiring else deadline
        elif scope == 'browser':
            retiring_browser = retiring
            deadline = current.overlap_until.isoformat() if retiring else deadline
    if selected:
        job = selected.job
        authority = job.credential.authority
        if job.action == 'import':
            retiring_browser = _import_retiring(job, selected.phase)
            deadline = job.overlap_until.isoformat() if retiring_browser else deadline
        if job.action == 'retire':
            old = fingerprint(job.base.public_pem)
            if authority.scope == 'control':
                retiring_control, deadline = [old], timezone.now().isoformat()
            elif authority.scope == 'browser':
                retiring_browser, deadline = [old], timezone.now().isoformat()
            else:
                instances[str(authority.instance_id)] = {'authorities': [old], 'retiring': [old], 'deadline': timezone.now().isoformat()}
        if job.credential.purpose == 'ca' and job.action not in ('refresh-crl', 'retire'):
            trust = _trust(job, selected.phase)
            included = {fingerprint(c.public_bytes(serialization.Encoding.PEM).decode()) for c in x509.load_pem_x509_certificates(trust.encode())}
            retiring = [fingerprint(job.base.public_pem)] if fingerprint(job.base.public_pem) in included and fingerprint(job.base.public_pem) != fingerprint(job.target.public_pem) else []
            if authority.scope == 'control':
                retiring_control = retiring
            elif authority.scope == 'browser':
                retiring_browser = retiring
            else:
                instances[str(authority.instance_id)] = {'authorities': sorted(included), 'retiring': retiring,
                    'deadline': job.overlap_until.isoformat() if retiring else None}
            deadline = job.overlap_until.isoformat() if retiring else None
        target = _target_pair(job, 'daemon', str(daemon.pk))
        if target and (job.credential.purpose != 'ca' or selected.phase in ('switch', 'retire') or job.emergency):
            identity.update(runtime.pair(target))
    management_url = identity.get('management_url', '')
    for active in _root_rollouts().filter(configured=True):
        if active.phase in ('switch', 'retire'):
            management_url = active.management_origins.get(str(daemon.pk), management_url)
    value = {'revision': next_revision, 'daemon_id': str(daemon.pk),
        'controller_id': _controller_identity(),
        'cert': identity['cert'], 'key': identity['key'], 'control_ca': credentials.get('control_trust', credentials['control_ca']['ca_cert']),
        'control_crl': credentials['control_crl'], 'webapp_ca': credentials.get('browser_trust', credentials['browser_ca']['ca_cert']),
        'webapp_url': management_url, 'webapp_fingerprint': fingerprint(credentials['browser']['cert']),
        'trust_deadline': deadline, 'retiring_control': retiring_control, 'retiring_browser': retiring_browser,
        'instances': instances}
    comparison = lambda data: {k: v for k, v in data.items() if k not in ('revision', 'digest')}
    if selected is None and previous and comparison(previous) == comparison(value):
        return None
    value['digest'] = hashlib.sha256(canonical(value)).hexdigest()
    pending = {'job': str(selected.job_id) if selected else None, 'phase': selected.phase if selected else 'baseline',
               'plan_revision': selected.phase_revision if selected else None,
               'body': {'boot_id': str(daemon.boot_id), 'credentials': value}}
    daemon.encrypted_credential_pending = encrypt(pending)
    daemon.save(update_fields=['encrypted_credential_pending'])
    return pending


def _controller_identity():
    from .controller import identity
    return identity()


def _import_retiring(job, phase):
    if phase == 'retire' or job.emergency:
        return []
    replacement = fingerprint(job.rollout.replacement_browser_trust)
    return [fingerprint(c.public_bytes(serialization.Encoding.PEM).decode())
            for c in x509.load_pem_x509_certificates(job.rollout.previous_browser_trust.encode())
            if fingerprint(c.public_bytes(serialization.Encoding.PEM).decode()) != replacement]


def _old_transport_credentials(pending):
    credentials = runtime.load()
    if pending['job']:
        job = CredentialJob.objects.select_related('credential__authority', 'base').get(pk=pending['job'])
        if job.credential.authority.scope == 'control' and job.credential.purpose == 'ca':
            controller = next((i.base for i in _family(job) if i.credential.purpose == 'controller'), None)
            if controller:
                credentials['controller'] = runtime.pair(controller)
            # Only for the existing saved-owner delivery. TLS verification stays
            # enabled; expired old control identities require operator recovery.
            credentials['control_trust'] = runtime.combine([job.target.public_pem, job.base.public_pem])
            credentials['control_crl'] = ''.join(g.public_pem for g in crls_for(job.credential.authority, credentials['control_trust']))
    return credentials


def sync_daemon(daemon_id):
    from .controller import Transport
    pending = _pending_for(daemon_id)
    if not pending:
        return
    daemon = Daemon.objects.get(pk=daemon_id)
    value = pending['body']['credentials']
    try:
        # A lost response may have already switched the listener. Probe with the
        # current issuer first, then deliver using the prior authenticated owner.
        probe_credentials = runtime.load()
        try:
            peer = Transport(daemon, lifecycle=True, credentials=probe_credentials)
            report = peer.request('/v2/status')
        except Exception:
            report = None
        receipt = None
        if not report or (report.get('credentials') or {}).get('digest') != value['digest'] or peer.peer_fingerprint != fingerprint(value['cert']):
            old_credentials = probe_credentials if report else _old_transport_credentials(pending)
            if pending['job'] and CredentialJob.objects.filter(pk=pending['job'], emergency=True).exists() and not report:
                # Recovery authenticates the exact previously issued daemon key,
                # independently of the compromised issuer. Chain/expiry checks
                # remain enabled and the pin is checked before sending the token.
                old_credentials['retiring_control'] = {}
            delivery_peer = Transport(daemon, lifecycle=True, credentials=old_credentials,
                pinned_server=fingerprint(decrypt(daemon.encrypted_identity)['cert']))
            receipt = delivery_peer.request('/v2/credentials', pending['body'])
        peer = Transport(daemon, lifecycle=True, credentials=probe_credentials)
        try:
            report = peer.request('/v2/status')
        except Exception:
            if (pending['job'] and CredentialJob.objects.filter(pk=pending['job'], action='retire', credential__authority__scope='control').exists()
                    and receipt and receipt.get('digest') == value['digest'] and receipt.get('revision') == value['revision']):
                report = {'boot_id': pending['body']['boot_id'], 'credentials': receipt}
                peer.peer_fingerprint = delivery_peer.peer_fingerprint
            else:
                raise
        status = report.get('credentials') or {}
        if (report['boot_id'] != pending['body']['boot_id'] or status.get('digest') != value['digest'] or
                status.get('revision') != value['revision'] or status.get('server_fingerprint') != fingerprint(value['cert']) or
                peer.peer_fingerprint != fingerprint(value['cert'])):
            raise ValueError('Credential activation not confirmed')
        with transaction.atomic():
            _lock()
            daemon.refresh_from_db()
            if (daemon.revoked or str(daemon.boot_id) != report['boot_id'] or
                    not daemon.encrypted_credential_pending or decrypt(daemon.encrypted_credential_pending)['body']['credentials']['digest'] != value['digest']):
                raise ValueError('Credential delivery superseded')
            identity = decrypt(daemon.encrypted_identity)
            identity.update(cert=value['cert'], key=value['key'], ca=value['control_ca'], lifecycle=value,
                            trust_generation=value['revision'] + 1, management_url=value['webapp_url'] or status.get('management_url', ''))
            daemon.encrypted_identity = encrypt(identity)
            daemon.credential_revision, daemon.trust_generation = value['revision'], value['revision'] + 1
            daemon.encrypted_credential_pending = None
            daemon.save(update_fields=['encrypted_identity', 'credential_revision', 'trust_generation', 'encrypted_credential_pending'])
            if pending['job']:
                CredentialParticipant.objects.filter(job_id=pending['job'], consumer='daemon:' + str(daemon.pk)).update(
                    phase=pending['phase'], state='confirmed', boot_id=daemon.boot_id, digest=value['digest'],
                    acknowledged_at=timezone.now(), error_code='', next_attempt=None)
    except Exception:
        if pending['job']:
            from datetime import timedelta
            from .credential_scheduler import backoff
            with transaction.atomic():
                _lock()
                participant = CredentialParticipant.objects.get(job_id=pending['job'], consumer='daemon:' + str(daemon.pk))
                participant.attempts += 1
                participant.error_code, participant.last_attempt = 'unreachable', timezone.now()
                participant.next_attempt = timezone.now() + timedelta(seconds=backoff(participant.attempts))
                participant.save()
                CredentialJob.objects.filter(pk=pending['job']).update(error_code='unreachable')
        raise
