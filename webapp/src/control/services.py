"""Transactions own mutations, bundle revisions, authorization effects and audit."""

import ipaddress
import uuid
import subprocess
import os
from datetime import datetime

from cryptography import x509
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from . import bundles, pki
from .crypto import decrypt, encrypt
from .forms import validate_configuration
from .models import AuditEvent, ControlLock, DeviceCertificate, Instance, VPNGroup, VPNUser
from .options import options, CIPHERS, pools, overlaps, device_limit


def lock():
    ControlLock.objects.select_for_update().get(pk=1)


def audit(actor, action, target):
    AuditEvent.objects.create(actor=actor, actor_name=actor.username, action=action, target=str(target)[:160])


def check_reservations(instance):
    config = instance.configuration
    validate_configuration(config)
    active = Instance.objects.filter(daemon_id=instance.daemon_id).exclude(desired_state="deleted").exclude(pk=instance.pk)
    if active.count() >= 16:
        raise ValidationError("At most 16 active instances are supported.")
    subnet = ipaddress.IPv4Network(config["subnet"])
    for other in active:
        net = ipaddress.IPv4Network(other.configuration["subnet"])
        if config["port"] == other.port or any(overlaps(a, b) for a in pools(config) for b in pools(other.configuration)) or str(instance.id).replace("-", "")[:12] == str(other.id).replace("-", "")[:12]:
            raise ValidationError("Port, interface or VPN subnet is already reserved.")
        if any(overlaps(ipaddress.ip_network(n), p) for n in config['allowed_destinations'] for p in pools(other.configuration)) or any(overlaps(ipaddress.ip_network(n), p) for n in other.configuration['allowed_destinations'] for p in pools(config)):
            raise ValidationError("An approved destination overlaps another VPN instance.")
    if instance._state.adding and Instance.objects.filter(daemon_id=instance.daemon_id).count() >= 256:
        raise ValidationError("At most 256 instance identities including tombstones are supported.")
    if Instance.objects.filter(name=instance.name).exclude(pk=instance.pk).exists():
        raise ValidationError("An instance with this name already exists.")


def save_revision(instance, renew_crl=False):
    material = decrypt(instance.encrypted_pki)
    if instance.configuration.get('hash_algorithm', 'default') != 'default' and 'tls_auth' not in material:
        raw = os.urandom(256).hex()
        material['tls_auth'] = '-----BEGIN OpenVPN Static key V1-----\n' + '\n'.join(raw[i:i+32] for i in range(0, len(raw), 32)) + '\n-----END OpenVPN Static key V1-----\n'
        instance.encrypted_pki = encrypt(material)
    bits = instance.configuration.get('dh_param_bits', 0)
    if bits and material.get('dh_param_bits') != bits:
        result = subprocess.run(['/usr/bin/openssl', 'genpkey', '-genparam', '-algorithm', 'DH',
                                 '-pkeyopt', f'group:ffdhe{bits}'], capture_output=True, timeout=20, check=True)
        material.update(dh_params=result.stdout.decode('ascii'), dh_param_bits=bits)
        instance.encrypted_pki = encrypt(material)
    if renew_crl:
        from .credential_inventory import ensure_authority
        policy = ensure_authority('instance', instance).policy
        from .credential_delivery import crls_for
        from .credential_inventory import inventory_instance
        # Record terminal device decisions before signing all live issuers' CRLs.
        inventory_instance(instance)
        lists = crls_for(policy.authority, material.get('trust_ca', material['ca_cert']), force=True)
        ca = x509.load_pem_x509_certificate(material['ca_cert'].encode())
        current = next(g for g in lists if x509.load_pem_x509_crl(g.public_pem.encode()).is_signature_valid(ca.public_key()))
        material['crl'], instance.crl_expires = current.public_pem, datetime.fromisoformat(current.metadata['valid_until'])
        if 'trust_ca' in material:
            material['trust_crl'] = ''.join(g.public_pem for g in lists)
        instance.encrypted_pki = encrypt(material)
    instance.save()
    bundles.generate(instance, material)
    from .credential_inventory import inventory_instance
    inventory_instance(instance)


@transaction.atomic
def save_instance(actor, data, instance_id=None):
    lock()
    instance = Instance.objects.get(pk=instance_id) if instance_id else Instance()
    if instance.desired_state == "deleted":
        raise ValidationError("Retired instances cannot be edited.")
    daemon = data['daemon']
    if daemon.revoked:
        raise ValidationError('Daemon has been revoked.')
    if instance_id and instance.daemon_id != daemon.pk:
        raise ValidationError('Host assignment is fixed. Retire and recreate the instance on the new daemon.')
    instance.daemon = daemon
    instance.name, instance.description, instance.endpoint = data["name"], data["description"], data["endpoint"]
    instance.configuration, instance.port = data["configuration"], data["configuration"]["port"]
    check_reservations(instance)
    if instance_id:
        instance.revision += 1
    else:
        material = pki.create(instance.id)
        material["crl"], instance.crl_expires = pki.crl(material, [], 1)
        instance.encrypted_pki = encrypt(material)
        instance.certificate_expires = x509.load_pem_x509_certificate(material["server_cert"].encode()).not_valid_after_utc
    save_revision(instance)
    audit(actor, "instance.updated" if instance_id else "instance.created", instance.name)
    return instance


@transaction.atomic
def instance_action(actor, instance_id, action):
    lock()
    instance = Instance.objects.get(pk=instance_id)
    if instance.desired_state == "deleted":
        raise ValidationError("Instance is already retired.")
    if action not in ("start", "stop", "restart", "retire", "renew-crl"):
        raise ValidationError("Unsupported action.")
    if action in ('start', 'restart') and instance.daemon.revoked:
        raise ValidationError('Cannot start instances on a revoked daemon.')
    if action in ('start', 'restart'):
        from .credential_lifecycle import issuance_allowed
        from .credential_inventory import ensure_authority
        authority = ensure_authority('instance', instance)
        issuance_allowed(authority)
        server = authority.credentials.filter(purpose='vpn-server').select_related('desired').first()
        if server and server.desired.revoked_at:
            raise ValidationError('The server identity has been revoked.')
    instance.revision += 1
    if action in ("start", "restart") and min(instance.certificate_expires, instance.crl_expires) <= timezone.now():
        raise ValidationError("Renew expired trust material before requesting a start or restart.")
    if action == "start":
        instance.desired_state = "running"
    elif action == "stop":
        instance.desired_state = "stopped"
    elif action == "restart":
        if instance.desired_state != "running":
            raise ValidationError("Request a start before a restart.")
        instance.restart_id = uuid.uuid4()
    elif action == "retire":
        instance.desired_state = "deleted"
        instance.port = None
        instance.devices.filter(revoked_at__isnull=True).update(revoked_at=timezone.now())
    save_revision(instance, renew_crl=action == "renew-crl")
    audit(actor, "instance." + action, instance.name)
    return instance


def has_grant(user, instance):
    return user.deleted_at is None and user.enabled and not instance.daemon.revoked and instance.desired_state != "deleted" and user.vpn_groups.filter(instances=instance).exists()


def revoke_lost_grants(devices=None):
    affected = set()
    devices = DeviceCertificate.objects.all() if devices is None else devices
    for device in devices.filter(revoked_at__isnull=True).select_related("user", "instance__daemon"):
        if not has_grant(device.user, device.instance):
            device.revoked_at = timezone.now()
            device.save(update_fields=["revoked_at"])
            affected.add(device.instance_id)
    for ident in affected:
        instance = Instance.objects.get(pk=ident)
        instance.revision += 1
        save_revision(instance, renew_crl=True)
    return affected


@transaction.atomic
def save_membership_form(actor, form, kind):
    lock()
    if isinstance(form.instance, VPNGroup) and not form.instance._state.adding:
        if not VPNGroup.objects.filter(pk=form.instance.pk).exists():
            raise ValidationError('This group was deleted. Return to Groups & access.')
    if isinstance(form.instance, VPNGroup):
        member_ids = [member.pk for member in form.cleaned_data['members']]
        if VPNUser.objects.filter(pk__in=member_ids).count() != len(member_ids):
            raise ValidationError('A selected VPN user was deleted. Reload the group before saving.')
    if isinstance(form.instance, VPNUser) and not form.instance._state.adding:
        if not VPNUser.objects.filter(pk=form.instance.pk).exists():
            raise ValidationError('This VPN user was deleted. Return to VPN users.')
    value = form.save()
    revoke_lost_grants()
    audit(actor, kind + ".saved", value.name)
    return value


def group_deletion_impact(group):
    """Saved-state preview only; deletion recomputes access under the control lock."""
    members = list(group.members.all())
    rows = []
    for instance in group.instances.select_related('daemon').all():
        lost = [user for user in members if user.enabled and not instance.daemon.revoked
                and instance.desired_state != 'deleted'
                and not user.vpn_groups.filter(instances=instance).exclude(pk=group.pk).exists()]
        rows.append({'instance': instance, 'users': lost})
    # Include any unrevoked certificates already lacking effective access as well.
    certificates = 0
    for device in DeviceCertificate.objects.filter(user__in=members, instance__in=group.instances.all(),
                                                    revoked_at__isnull=True).select_related('user', 'instance__daemon'):
        other_grant = device.user.vpn_groups.filter(instances=device.instance).exclude(pk=group.pk).exists()
        if not (device.user.enabled and not device.instance.daemon.revoked
                and device.instance.desired_state != 'deleted' and other_grant):
            certificates += 1
    return {'members': members, 'impact': rows, 'certificate_count': certificates}


@transaction.atomic
def delete_group(actor, group_id):
    lock()
    from .auth import can_manage
    actor = get_user_model().objects.filter(pk=actor.pk, is_active=True).first()
    if actor is None or not can_manage(actor):
        raise PermissionDenied
    group = VPNGroup.objects.filter(pk=group_id).first()
    if group is None:
        return None
    name = group.name
    user_ids = list(group.members.values_list('pk', flat=True))
    instance_ids = list(group.instances.values_list('pk', flat=True))
    devices = DeviceCertificate.objects.filter(user_id__in=user_ids, instance_id__in=instance_ids)
    before = devices.filter(revoked_at__isnull=True).count()
    group.delete()
    affected = revoke_lost_grants(devices)
    revoked = before - devices.filter(revoked_at__isnull=True).count()
    audit(actor, 'vpn-group.deleted', f'{group_id}: {name}')
    return {'name': name, 'revoked': revoked, 'affected': affected}


@transaction.atomic
def delete_vpn_users(actor, user_ids):
    """Retain terminal user identities and certificate history; remove live access."""
    lock()
    from .auth import can_manage
    actor = get_user_model().objects.filter(pk=actor.pk, is_active=True).first()
    if actor is None or not can_manage(actor):
        raise PermissionDenied
    users = list(VPNUser.objects.filter(pk__in=user_ids))
    ids = [user.pk for user in users]
    devices = DeviceCertificate.objects.filter(user_id__in=ids)
    before = devices.filter(revoked_at__isnull=True).count()
    VPNUser.objects.filter(pk__in=ids).update(enabled=False, deleted_at=timezone.now())
    VPNGroup.members.through.objects.filter(vpnuser_id__in=ids).delete()
    affected = revoke_lost_grants(devices)
    revoked = before - devices.filter(revoked_at__isnull=True).count()
    for user in users:
        audit(actor, 'vpn-user.deleted', f'{user.pk}: {user.name}')
    return {'deleted': len(users), 'revoked': revoked, 'affected': affected}


@transaction.atomic
def issue_profile(actor, instance_id, user, label):
    lock()
    instance = Instance.objects.get(pk=instance_id)
    user = VPNUser.objects.filter(pk=user.pk).first()
    if user is None:
        raise ValidationError('This VPN user is no longer available.')
    if not has_grant(user, instance):
        raise ValidationError("This enabled VPN user needs a group grant for this instance.")
    if min(instance.certificate_expires, instance.crl_expires) <= timezone.now():
        raise ValidationError("Instance trust material must be renewed before issuing profiles.")
    device = DeviceCertificate(instance=instance, user=user, label=label)
    material = decrypt(instance.encrypted_pki)
    ca, key = pki.load(material)
    from .credential_inventory import ensure_authority, inventory_instance
    policy = ensure_authority('instance', instance).policy
    from .credential_lifecycle import issuance_allowed
    issuance_allowed(policy.authority)
    from .models import CredentialJob
    from .credential_lifecycle import OPEN_STATES
    if CredentialJob.objects.filter(credential__authority=policy.authority, credential__purpose='ca',
            state__in=OPEN_STATES).exclude(action='refresh-crl').exists():
        raise ValidationError('New profiles are suspended until the CA transition completes.')
    server = policy.authority.credentials.filter(purpose='vpn-server').select_related('desired').first()
    if server and server.desired.revoked_at:
        raise ValidationError('The server identity has been revoked.')
    cert, client_key = pki.issue(ca, key, "device-" + str(device.id), days=policy.device_days, subject=policy.subject)
    device.serial, device.certificate, device.expires_at = format(cert.serial_number, "x"), pki.pem(cert), cert.not_valid_after_utc
    device.save()
    inventory_instance(instance)
    c = instance.configuration
    o = options(c)
    cipher = ':'.join(CIPHERS) if o['encryption_cipher'] == 'default' else o['encryption_cipher']
    config = ["client", "dev tun", 'proto ' + ('udp4' if o['protocol'] == 'udp' else 'tcp4-client'), f"remote {instance.endpoint} {c['port']}",
              "resolv-retry infinite", "nobind", "persist-key", "persist-tun", "remote-cert-tls server",
              f"verify-x509-name server-{instance.id} name", "tls-version-min 1.2", "auth-nocache", "allow-compression no",
              'data-ciphers ' + cipher, "verb 3"]
    if o['protocol'] == 'udp':
        config.append('explicit-exit-notify 1')
    if o['hash_algorithm'] != 'default':
        config += ['auth ' + o['hash_algorithm'], 'key-direction 1', '<tls-auth>', material['tls_auth'].strip(), '</tls-auth>']
    if o['dh_param_bits']:
        config.append('tls-groups ffdhe' + str(o['dh_param_bits']))
    if o['block_outside_dns']:
        config.append('ignore-unknown-option block-outside-dns')
    for key, directive in (('tunnel_mtu', 'tun-mtu'), ('mss_mtu', 'mssfix'), ('fragment_mtu', 'fragment')):
        if o[key] is not None:
            config.append(f'{directive} {o[key]}')
    if device_limit(c) is not None:
        instance.revision += 1
        save_revision(instance)
    for name, content in (("ca", material["ca_cert"]), ("cert", pki.pem(cert)), ("key", pki.private(client_key))):
        config.extend([f"<{name}>", content.strip(), f"</{name}>"])
    audit(actor, "device.issued", device.id)
    return device, "\n".join(config) + "\n"


@transaction.atomic
def revoke_device(actor, device_id, *, reason='unspecified'):
    lock()
    from .credential_lifecycle import REASONS
    if reason not in REASONS:
        raise ValidationError('Unsupported revocation reason.')
    device = DeviceCertificate.objects.select_related("instance").get(pk=device_id)
    if device.revoked_at is None:
        device.revoked_at = timezone.now()
        device.revocation_reason = reason
        device.save(update_fields=["revoked_at", "revocation_reason"])
        instance = device.instance
        instance.revision += 1
        save_revision(instance, renew_crl=True)
        audit(actor, "device.revoked", device.id)


@transaction.atomic
def save_account(actor, data, account_id=None):
    lock()
    User = get_user_model()
    account = User.objects.get(pk=account_id) if account_id else User()
    if account_id == actor.pk and (not data["enabled"] or data["role"] != "admin"):
        raise ValidationError("You cannot disable or demote your own administrator account.")
    account.username, account.is_active = data["username"], data["enabled"]
    account.is_superuser = data["role"] == "admin"
    account.is_staff = account.is_superuser
    if data["password"]:
        account.set_password(data["password"])
    account.save()
    account.groups.clear()
    if not account.is_superuser:
        group, _ = Group.objects.get_or_create(name="Operators" if data["role"] == "operator" else "Viewers")
        account.groups.add(group)
    audit(actor, "account.saved", account.username)
    return account
