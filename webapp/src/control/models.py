import uuid
from django.conf import settings
from django.db import models


class ControlLock(models.Model):
    """One row serializes reservations and security-sensitive configuration writes."""
    id = models.PositiveSmallIntegerField(primary_key=True, default=1)


class Installation(models.Model):
    """Versioned, atomically initialized installation vault; no plaintext keys."""
    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    identity = models.UUIDField(default=uuid.uuid4, editable=False)
    version = models.PositiveSmallIntegerField(default=1)
    salt = models.BinaryField()
    wrapped_key = models.BinaryField()
    encrypted_credentials = models.BinaryField()


class Daemon(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=80)
    origin = models.URLField()
    enrollment_id = models.UUIDField(null=True)
    boot_id = models.UUIDField(null=True)
    encrypted_identity = models.BinaryField(null=True)
    provisioned = models.BooleanField(default=False)
    revoked = models.BooleanField(default=False)
    sequence = models.PositiveBigIntegerField(default=0)
    observed_boot_id = models.CharField(max_length=36, blank=True)
    verified_address = models.GenericIPAddressField(null=True, blank=True)
    last_contact = models.DateTimeField(null=True)
    error = models.CharField(max_length=160, blank=True)
    shutdown_confirmed = models.BooleanField(default=False)
    externally_fenced = models.BooleanField(default=False)
    generation = models.PositiveIntegerField(default=1)
    trust_generation = models.PositiveIntegerField(default=1)
    credential_revision = models.PositiveBigIntegerField(default=0)
    encrypted_credential_pending = models.BinaryField(null=True, editable=False)
    replaces = models.OneToOneField('self', null=True, blank=True, on_delete=models.PROTECT,
                                   related_name='replacement')

    def __str__(self):
        return self.name


class UpdatePolicy(models.Model):
    """One fleet row and optional full overrides, keyed by daemon UUID."""
    scope = models.CharField(max_length=36, primary_key=True)
    daemon = models.OneToOneField(Daemon, null=True, on_delete=models.PROTECT, related_name='update_policy')
    revision = models.PositiveBigIntegerField(default=0)
    settings = models.JSONField(null=True)
    acknowledged = models.PositiveBigIntegerField(null=True)
    acknowledged_hash = models.CharField(max_length=64, blank=True)
    ceiling = models.CharField(max_length=12, blank=True)
    next_window = models.DateTimeField(null=True)
    updated_at = models.DateTimeField(auto_now=True)


class DaemonUpdateState(models.Model):
    """Bounded protocol checkpoint. Never reused by replacement registrations."""
    daemon = models.OneToOneField(Daemon, primary_key=True, on_delete=models.PROTECT, related_name='spot')
    enrollment = models.UUIDField()
    generation = models.PositiveIntegerField()
    cursor = models.PositiveBigIntegerField(default=0)
    summary = models.JSONField(default=dict)
    inventory = models.JSONField(default=dict)
    last_check_result = models.CharField(max_length=48, blank=True)
    last_install = models.DateTimeField(null=True)
    events = models.JSONField(default=list)
    gap = models.BooleanField(default=False)
    command = models.JSONField(null=True)
    confirmed = models.UUIDField(null=True)
    heartbeat = models.DateTimeField(null=True)
    next_poll = models.DateTimeField(null=True)
    error = models.CharField(max_length=40, blank=True)


class UpdateJob(models.Model):
    daemon = models.ForeignKey(Daemon, on_delete=models.PROTECT, related_name='update_jobs')
    job = models.UUIDField()
    source = models.CharField(max_length=16)
    actor = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=48)
    revision = models.PositiveBigIntegerField(null=True)
    digest = models.CharField(max_length=64, blank=True)
    window = models.CharField(max_length=80, blank=True)
    expires = models.DateTimeField(null=True)
    stage = models.CharField(max_length=48)
    attempts = models.PositiveIntegerField(default=0)
    attempt = models.UUIDField(null=True)
    created = models.DateTimeField(auto_now_add=True)
    started = models.DateTimeField(null=True)
    finished = models.DateTimeField(null=True)
    evidence = models.JSONField(default=dict)
    confirmed_at = models.DateTimeField(null=True)

    class Meta:
        unique_together = [('daemon', 'job')]
        indexes = [models.Index(fields=['daemon', '-created'], name='spot_job_recent')]


class UpdateEvent(models.Model):
    daemon = models.ForeignKey(Daemon, on_delete=models.PROTECT)
    sequence = models.PositiveBigIntegerField()
    job = models.ForeignKey(UpdateJob, on_delete=models.CASCADE, related_name='history')
    detail = models.JSONField()

    class Meta:
        unique_together = [('daemon', 'sequence')]


class UpdatePackageChange(models.Model):
    job = models.ForeignKey(UpdateJob, on_delete=models.CASCADE, related_name='changes')
    name = models.CharField(max_length=128)
    architecture = models.CharField(max_length=32)
    before = models.CharField(max_length=256, null=True)
    after = models.CharField(max_length=256, null=True)

    class Meta:
        unique_together = [('job', 'name', 'architecture')]


class UpdateGrant(models.Model):
    """Expiry prevents new starts; only verification or recovery frees the slot."""
    job = models.UUIDField(primary_key=True)
    daemon = models.ForeignKey(Daemon, on_delete=models.PROTECT)
    generation = models.PositiveIntegerField()
    revision = models.PositiveBigIntegerField()
    group = models.CharField(max_length=48)
    active_group = models.CharField(max_length=48, null=True, unique=True)
    expires = models.DateTimeField()
    released = models.DateTimeField(null=True)


class PeerTokenRotation(models.Model):
    daemon = models.OneToOneField(Daemon, on_delete=models.PROTECT, related_name='token_rotation')
    generation = models.PositiveBigIntegerField(default=1)
    encrypted_pending = models.BinaryField(null=True, editable=False)
    deadline = models.DateTimeField(null=True)
    confirmed_at = models.DateTimeField(null=True)
    error_code = models.CharField(max_length=32, blank=True)


class SecretOperation(models.Model):
    kind = models.CharField(max_length=16, unique=True)
    generation = models.PositiveBigIntegerField(default=1)
    state = models.CharField(max_length=24)
    salt = models.BinaryField(null=True, editable=False)
    wrapped_key = models.BinaryField(null=True, editable=False)
    updated_at = models.DateTimeField(auto_now=True)


class Instance(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=80, unique=True)
    description = models.CharField(max_length=240, blank=True)
    endpoint = models.CharField(max_length=253)
    port = models.PositiveIntegerField(null=True)
    daemon = models.ForeignKey(Daemon, on_delete=models.PROTECT, related_name='instances')
    configuration = models.JSONField()
    desired_state = models.CharField(max_length=8, default="stopped", choices=[(s, s) for s in ("running", "stopped", "deleted")])
    revision = models.PositiveBigIntegerField(default=1)
    restart_id = models.UUIDField(null=True, blank=True)
    encrypted_pki = models.BinaryField()
    certificate_expires = models.DateTimeField()
    crl_expires = models.DateTimeField()
    observed_state = models.CharField(max_length=16, default="unknown")
    applied_revision = models.PositiveBigIntegerField(null=True)
    accepted_revision = models.PositiveBigIntegerField(null=True)
    daemon_boot_id = models.CharField(max_length=36, blank=True)
    runtime_error = models.CharField(max_length=160, blank=True)
    observed_at = models.DateTimeField(null=True)
    diagnostics = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=['daemon', 'port'], name='unique_daemon_port')]

    def __str__(self):
        return self.name

    @property
    def pending(self):
        return self.applied_revision != self.revision


class Bundle(models.Model):
    instance = models.ForeignKey(Instance, on_delete=models.PROTECT, related_name="bundles")
    revision = models.PositiveBigIntegerField()
    manifest = models.JSONField()
    encrypted_files = models.BinaryField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["instance", "revision"], name="unique_instance_revision")]
        ordering = ["-revision"]


class ActiveVPNUserManager(models.Manager):
    def get_queryset(self):
        return super().get_queryset().filter(deleted_at__isnull=True)


class VPNUser(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=80, unique=True)
    email = models.EmailField(blank=True)
    enabled = models.BooleanField(default=True)
    deleted_at = models.DateTimeField(null=True, editable=False)
    objects = ActiveVPNUserManager()
    all_objects = models.Manager()

    class Meta:
        ordering = ["name"]
        base_manager_name = 'all_objects'
        default_manager_name = 'objects'
        constraints = [models.CheckConstraint(condition=models.Q(deleted_at__isnull=True) | models.Q(enabled=False),
                                              name='deleted_vpn_user_disabled')]

    def __str__(self):
        return self.name


class VPNGroup(models.Model):
    name = models.CharField(max_length=80, unique=True)
    members = models.ManyToManyField(VPNUser, blank=True, related_name="vpn_groups")
    instances = models.ManyToManyField(Instance, blank=True, related_name="vpn_groups")

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class DeviceCertificate(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(VPNUser, on_delete=models.PROTECT, related_name="certificates")
    instance = models.ForeignKey(Instance, on_delete=models.PROTECT, related_name="devices")
    label = models.CharField(max_length=80)
    serial = models.CharField(max_length=48, unique=True)
    certificate = models.TextField()
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True)
    revocation_reason = models.CharField(max_length=32, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AuditEvent(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    actor_name = models.CharField(max_length=150)
    action = models.CharField(max_length=80)
    target = models.CharField(max_length=160)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class LoginThrottle(models.Model):
    fingerprint = models.CharField(max_length=64, primary_key=True)
    attempts = models.PositiveIntegerField(default=0)
    window_start = models.DateTimeField()


from .credential_models import (CertificateAuthority, CredentialPolicy, ManagedCredential,
                                CredentialGeneration, CredentialJob, CredentialParticipant,
                                CredentialRenewal, DeviceRenewalChallenge, CredentialRollout, BrowserCertificateSource)
