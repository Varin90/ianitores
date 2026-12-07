"""Restricted configuration grammar and temporary bundle materialization."""

import os

from .config import interface
from .state import atomic_write


def permitted_config(ident, config, runtime):
    import ipaddress
    net = ipaddress.IPv4Network(config["subnet"])
    lines = ["proto udp4", f"port {config['port']}", f"dev {interface(ident)}", "dev-type tun", "topology subnet",
             f"server {net.network_address} {net.netmask}", "dh none", "tls-version-min 1.2", "remote-cert-tls client", "verify-client-cert require",
             "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "allow-compression no", "disable-dco",
             "script-security 1", "persist-key", "persist-tun", "verb 3",
             f"max-clients {config['max_clients']}", f"keepalive {config['keepalive']['interval']} {config['keepalive']['timeout']}",
             f"management {runtime / (ident + '.sock')} unix"]
    for directive, name in (("ca", "ca.crt"), ("cert", "server.crt"), ("key", "server.key"), ("crl-verify", "crl.pem")):
        lines.append(f"{directive} {name}")
    for route in config["allowed_destinations"]:
        dest = ipaddress.IPv4Network(route)
        lines.append(f'push "route {dest.network_address} {dest.netmask}"')
    for dns in config["dns_servers"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    return "\n".join(lines) + "\n"


def materialize(files, directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    for name, content in files.items():
        atomic_write(directory / name, content.encode())
    return directory / "server.conf"
