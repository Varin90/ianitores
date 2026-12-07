"""Database-owned versioned bundles for the restricted daemon v2 receiver."""

import hashlib
import ipaddress
import json

from .crypto import decrypt, encrypt
from .models import Bundle


def server_config(instance):
    c = instance.configuration
    subnet = ipaddress.IPv4Network(c["subnet"])
    ident = str(instance.id)
    lines = ["proto udp4", f"port {c['port']}", "dev iv" + ident.replace("-", "")[:12], "dev-type tun", "topology subnet",
             f"server {subnet.network_address} {subnet.netmask}", "dh none", "tls-version-min 1.2", "remote-cert-tls client",
             "verify-client-cert require", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "allow-compression no",
             "disable-dco", "script-security 1", "persist-key", "persist-tun", "verb 3",
             f"max-clients {c['max_clients']}", f"keepalive {c['keepalive']['interval']} {c['keepalive']['timeout']}",
             f"management /run/ianitores/{ident}.sock unix", "ca ca.crt", "cert server.crt", "key server.key", "crl-verify crl.pem"]
    for item in c["allowed_destinations"]:
        route = ipaddress.IPv4Network(item)
        lines.append(f'push "route {route.network_address} {route.netmask}"')
    for dns in c["dns_servers"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    return "\n".join(lines) + "\n"


def generate(instance, material):
    files = {} if instance.desired_state == "deleted" else {
        "server.conf": server_config(instance), "ca.crt": material["ca_cert"], "server.crt": material["server_cert"],
        "server.key": material["server_key"], "crl.pem": material["crl"]}
    manifest = {"bundle_version": 1, "instance_id": str(instance.id), "revision": instance.revision,
                "desired_state": instance.desired_state, "restart_id": str(instance.restart_id) if instance.restart_id and instance.desired_state != "deleted" else None,
                "network_policy": instance.configuration,
                "files": [{"name": name, "bytes": len(content.encode()), "sha256": hashlib.sha256(content.encode()).hexdigest(),
                           "mode": "0600", "private": name.endswith(".key")} for name, content in files.items()]}
    return Bundle.objects.create(instance=instance, revision=instance.revision, manifest=manifest, encrypted_files=encrypt(files))


def inspect(bundle):
    files = decrypt(bundle.encrypted_files)
    expected_names = set() if bundle.manifest["desired_state"] == "deleted" else {"server.conf", "ca.crt", "server.crt", "server.key", "crl.pem"}
    if set(files) != expected_names or {f["name"] for f in bundle.manifest["files"]} != expected_names:
        raise ValueError("Bundle contains unexpected files")
    for entry in bundle.manifest["files"]:
        content = files[entry["name"]].encode()
        if len(content) != entry["bytes"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("Bundle manifest mismatch")
    return files


def manifest_json(bundle):
    return json.dumps(bundle.manifest, indent=2, sort_keys=True) + "\n"
