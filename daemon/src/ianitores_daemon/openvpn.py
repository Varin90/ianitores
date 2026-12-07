"""Render supported options only; private files stay in a root-only directory."""

import os

from .config import interface
from .state import atomic_write


def render(ident, config, directory, runtime):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    for field, name in (("ca_cert", "ca.crt"), ("server_cert", "server.crt"), ("server_key", "server.key"), ("crl", "crl.pem")):
        atomic_write(directory / name, config["pki"][field].encode())
    import ipaddress
    net = ipaddress.IPv4Network(config["subnet"])
    lines = ["proto udp4", f"port {config['port']}", f"dev {interface(ident)}", "dev-type tun", "topology subnet",
             f"server {net.network_address} {net.netmask}", "dh none", "tls-version-min 1.2", "remote-cert-tls client",
             "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "allow-compression no", "disable-dco",
             "script-security 1", "verify-client-cert require", "persist-key", "persist-tun", "verb 3",
             f"max-clients {config['max_clients']}", f"keepalive {config['keepalive']['interval']} {config['keepalive']['timeout']}",
             f"management {runtime / (ident + '.sock')} unix"]
    for directive, name in (("ca", "ca.crt"), ("cert", "server.crt"), ("key", "server.key"), ("crl-verify", "crl.pem")):
        lines.append(f"{directive} {directory / name}")
    for route in config["allowed_destinations"]:
        dest = ipaddress.IPv4Network(route)
        lines.append(f'push "route {dest.network_address} {dest.netmask}"')
    for dns in config["dns_servers"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    path = directory / "server.conf"
    atomic_write(path, ("\n".join(lines) + "\n").encode())
    return path
