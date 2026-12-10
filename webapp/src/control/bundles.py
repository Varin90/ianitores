"""Database-owned versioned bundles for the restricted daemon v2 receiver."""

import hashlib
import ipaddress
import json
from django.utils import timezone
from .options import options, CIPHERS, extra_server_lines, device_limit

from .crypto import decrypt, encrypt
from .models import Bundle


def server_config(instance):
    c = instance.configuration
    subnet = ipaddress.IPv4Network(c["subnet"])
    o = options(c)
    cipher = ':'.join(CIPHERS) if o['encryption_cipher'] == 'default' else o['encryption_cipher']
    ident = str(instance.id)
    lines = ['proto ' + ('udp4' if o['protocol'] == 'udp' else 'tcp4-server'), f"port {c['port']}", "dev iv" + ident.replace("-", "")[:12], "dev-type tun", "topology subnet",
             f"server {subnet.network_address} {subnet.netmask}", 'dh dh.pem' if o['dh_param_bits'] else "dh none", "tls-version-min 1.2", "remote-cert-tls client",
             "verify-client-cert require", 'data-ciphers ' + cipher, "allow-compression no",
             "disable-dco", "script-security 1", "persist-key", "persist-tun", 'verb 5' if o['debug_output'] else "verb 3",
             f"max-clients {c['max_clients']}", f"keepalive {c['keepalive']['interval']} {c['keepalive']['timeout']}",
             f"management /run/ianitores/{ident}.sock unix", "ca ca.crt", "cert server.crt", "key server.key", "crl-verify crl.pem"]
    for item in c["allowed_destinations"]:
        route = ipaddress.ip_network(item)
        lines.append(f'push "route {route.network_address} {route.netmask}"' if route.version == 4 else f'push "route-ipv6 {route}"')
    for dns in c["dns_servers"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    return "\n".join(lines + extra_server_lines(c)) + "\n"


def generate(instance, material):
    files = {} if instance.desired_state == "deleted" else {
        "server.conf": server_config(instance), "ca.crt": material.get('trust_ca', material["ca_cert"]), "server.crt": material["server_cert"],
        "server.key": material["server_key"], "crl.pem": material.get('trust_crl', material["crl"])}
    if files and instance.configuration.get('dh_param_bits', 0):
        files['dh.pem'] = material['dh_params']
    if files and instance.configuration.get('hash_algorithm', 'default') != 'default':
        files['tls-auth.key'] = material['tls_auth']
    policy = dict(instance.configuration)
    if files and device_limit(policy) is not None:
        policy['devices'] = {'device-' + str(d.id): str(d.user_id) for d in instance.devices.filter(
            revoked_at__isnull=True, expires_at__gt=timezone.now())}
    manifest = {"bundle_version": 1, "instance_id": str(instance.id), "revision": instance.revision,
                "desired_state": instance.desired_state, "restart_id": str(instance.restart_id) if instance.restart_id and instance.desired_state != "deleted" else None,
                "network_policy": policy,
                "files": [{"name": name, "bytes": len(content.encode()), "sha256": hashlib.sha256(content.encode()).hexdigest(),
                           "mode": "0600", "private": name.endswith(".key")} for name, content in files.items()]}
    return Bundle.objects.create(instance=instance, revision=instance.revision, manifest=manifest, encrypted_files=encrypt(files))


def inspect(bundle):
    files = decrypt(bundle.encrypted_files)
    expected_names = set() if bundle.manifest["desired_state"] == "deleted" else {"server.conf", "ca.crt", "server.crt", "server.key", "crl.pem"}
    if expected_names and bundle.manifest['network_policy'].get('dh_param_bits', 0):
        expected_names.add('dh.pem')
    if expected_names and bundle.manifest['network_policy'].get('hash_algorithm', 'default') != 'default':
        expected_names.add('tls-auth.key')
    if set(files) != expected_names or {f["name"] for f in bundle.manifest["files"]} != expected_names:
        raise ValueError("Bundle contains unexpected files")
    for entry in bundle.manifest["files"]:
        content = files[entry["name"]].encode()
        if len(content) != entry["bytes"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("Bundle manifest mismatch")
    return files


def manifest_json(bundle):
    return json.dumps(bundle.manifest, indent=2, sort_keys=True) + "\n"
