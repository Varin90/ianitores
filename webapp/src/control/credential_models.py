"""Durable inventory, policies, renewal and staged-delivery journals."""
import uuid

from django.db import models
from django.utils import timezone


class CertificateAuthority(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    schema_version = models.PositiveSmallIntegerField(default=1)
    scope = models.CharField(max_length=16, choices=[(v, v) for v in ('browser', 'control', 'instance')])
    owner_key = models.CharField(max_length=100, unique=True)
    instance = models.OneToOneField('Instance', null=True, blank=True, on_delete=models.PROTECT)
    policy = models.ForeignKey('CredentialPolicy', null=True, on_delete=models.PROTECT, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True)
    blocked_at = models.DateTimeField(null=True, blank=True)
    blocked_reason = models.CharField(max_length=24, blank=True)


class CredentialPolicy(models.Model):
    """Append-only policy revisions: signed objects retain their issuance policy."""
    authority = models.ForeignKey(CertificateAuthority, on_delete=models.PROTECT, related_name='policies')
    schema_version = models.PositiveSmallIntegerField(default=1)
    revision = models.PositiveIntegerField()
    ca_days = models.PositiveIntegerField(default=3650)
    deployment_days = models.PositiveIntegerField(default=90)
    server_days = models.PositiveIntegerField(default=365)
    device_days = models.PositiveIntegerField(default=365)
    crl_days = models.PositiveIntegerField(default=7)
    rollout_seconds = models.PositiveIntegerField(default=3600)
    overlap_seconds = models.PositiveIntegerField(default=3600)
    subject = models.JSONField(default=dict, blank=True)
    approved_sans = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['authority', 'revision'], name='unique_ca_policy_revision')]

    def clean(self):
        from .credential_policy import validate_policy
        validate_policy(self)


class ManagedCredential(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    schema_version = models.PositiveSmallIntegerField(default=1)
    authority = models.ForeignKey(CertificateAuthority, on_delete=models.PROTECT, related_name='credentials')
    owner_key = models.CharField(max_length=100)
    purpose = models.CharField(max_length=24, choices=[(v, v) for v in
        ('ca', 'browser', 'controller', 'daemon', 'vpn-server', 'vpn-device', 'crl')])
    desired = models.ForeignKey('CredentialGeneration', null=True, on_delete=models.PROTECT, related_name='+')
    active = models.ForeignKey('CredentialGeneration', null=True, on_delete=models.PROTECT, related_name='+')
    observed_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['authority', 'purpose', 'owner_key'], name='unique_managed_credential')]


class CredentialGeneration(models.Model):
    credential = models.ForeignKey(ManagedCredential, on_delete=models.PROTECT, related_name='generations')
    schema_version = models.PositiveSmallIntegerField(default=1)
    number = models.PositiveIntegerField()
    issuer = models.ForeignKey('self', null=True, blank=True, on_delete=models.PROTECT, related_name='issued')
    policy = models.ForeignKey(CredentialPolicy, on_delete=models.PROTECT)
    source = models.CharField(max_length=16, default='internal', choices=[(v, v) for v in ('internal', 'upload', 'path')])
    public_pem = models.TextField()
    encrypted_private = models.BinaryField(null=True, editable=False)
    metadata = models.JSONField()
    state = models.CharField(max_length=16, default='current', choices=[(v, v) for v in
        ('staged', 'current', 'retiring', 'retired', 'revoked')])
    revoked_at = models.DateTimeField(null=True, blank=True)
    revocation_reason = models.CharField(max_length=32, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['credential', 'number'], name='unique_credential_generation'),
        ]


class CredentialJob(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    schema_version = models.PositiveSmallIntegerField(default=1)
    idempotency_key = models.CharField(max_length=160, unique=True)
    credential = models.ForeignKey(ManagedCredential, on_delete=models.PROTECT, related_name='jobs')
    target = models.ForeignKey(CredentialGeneration, null=True, on_delete=models.PROTECT)
    base = models.ForeignKey(CredentialGeneration, null=True, on_delete=models.PROTECT, related_name='+')
    parent = models.ForeignKey('self', null=True, on_delete=models.PROTECT, related_name='children')
    reason = models.CharField(max_length=32, blank=True)
    emergency = models.BooleanField(default=False)
    action = models.CharField(max_length=24, choices=[(v, v) for v in
        ('renew', 'rotate-key', 'revoke', 'import', 'retire', 'compromise', 'refresh-crl')])
    state = models.CharField(max_length=24, default='pending', choices=[(v, v) for v in
        ('pending', 'staged', 'delivering', 'awaiting-confirmation', 'complete', 'failed', 'cancelled')])
    due_at = models.DateTimeField()
    deadline = models.DateTimeField(null=True)
    overlap_until = models.DateTimeField(null=True)
    attempts = models.PositiveIntegerField(default=0)
    next_attempt = models.DateTimeField(null=True)
    error_code = models.CharField(max_length=48, blank=True)
    last_attempt_at = models.DateTimeField(null=True)
    completed_at = models.DateTimeField(null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class CredentialParticipant(models.Model):
    job = models.ForeignKey(CredentialJob, on_delete=models.PROTECT, related_name='participants')
    consumer = models.CharField(max_length=100)
    state = models.CharField(max_length=24, default='pending')
    confirmed = models.ForeignKey(CredentialGeneration, null=True, on_delete=models.PROTECT)
    boot_id = models.UUIDField(null=True)
    acknowledged_at = models.DateTimeField(null=True)
    last_attempt = models.DateTimeField(null=True)
    attempts = models.PositiveIntegerField(default=0)
    next_attempt = models.DateTimeField(null=True)
    error_code = models.CharField(max_length=48, blank=True)
    phase = models.CharField(max_length=16, blank=True)
    digest = models.CharField(max_length=64, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['job', 'consumer'], name='unique_credential_participant')]


class CredentialRenewal(models.Model):
    """One durable scheduler cursor per identity; signed history stays in jobs."""
    credential = models.OneToOneField(ManagedCredential, on_delete=models.PROTECT, related_name='renewal')
    base = models.ForeignKey(CredentialGeneration, on_delete=models.PROTECT, related_name='+')
    due_at = models.DateTimeField()
    next_check = models.DateTimeField(default=timezone.now, db_index=True)
    state = models.CharField(max_length=32, default='scheduled')
    job = models.ForeignKey(CredentialJob, null=True, on_delete=models.PROTECT)
    attempts = models.PositiveIntegerField(default=0)
    last_checked = models.DateTimeField(null=True)
    last_attempt = models.DateTimeField(null=True)
    error_code = models.CharField(max_length=48, blank=True)


class DeviceRenewalChallenge(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    device = models.ForeignKey('DeviceCertificate', on_delete=models.PROTECT)
    nonce_hash = models.BinaryField(editable=False)
    intent = models.CharField(max_length=8)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True)


class CredentialRollout(models.Model):
    job = models.OneToOneField(CredentialJob, on_delete=models.PROTECT, related_name='rollout')
    phase = models.CharField(max_length=16, default='trust')
    configured = models.BooleanField(default=False)
    instance_revision = models.PositiveBigIntegerField(null=True)
    phase_revision = models.PositiveIntegerField(default=1)
    management_origins = models.JSONField(default=dict, blank=True)
    previous_browser_trust = models.TextField(blank=True)
    replacement_browser_trust = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)


class BrowserCertificateSource(models.Model):
    """Selected input and public import status; private copies live in the vault."""
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    mode = models.CharField(max_length=16, default='internal', choices=[
        ('internal', 'Internally managed'), ('upload', 'Upload bundle'), ('path', 'Configured path')])
    certificate_path = models.CharField(max_length=512, blank=True)
    key_path = models.CharField(max_length=512, blank=True)
    fingerprint = models.CharField(max_length=64, blank=True)
    error_code = models.CharField(max_length=48, blank=True)
    last_checked = models.DateTimeField(null=True)
    next_check = models.DateTimeField(default=timezone.now)
