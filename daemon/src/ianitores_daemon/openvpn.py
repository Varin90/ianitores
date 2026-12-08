"""Restricted configuration grammar and temporary bundle materialization."""

import os

from .config import interface
from .state import atomic_write
from .options import options, CIPHERS, extra_server_lines


def permitted_config(ident, config, runtime):
    import ipaddress
    net = ipaddress.IPv4Network(config["subnet"])
    o = options(config)
    cipher = ':'.join(CIPHERS) if o['encryption_cipher'] == 'default' else o['encryption_cipher']
    lines = ["proto " + ('udp4' if o['protocol'] == 'udp' else 'tcp4-server'), f"port {config['port']}", f"dev {interface(ident)}", "dev-type tun", "topology subnet",
             f"server {net.network_address} {net.netmask}", 'dh dh.pem' if o['dh_param_bits'] else "dh none", "tls-version-min 1.2", "remote-cert-tls client", "verify-client-cert require",
             "data-ciphers " + cipher, "allow-compression no", "disable-dco",
             "script-security 1", "persist-key", "persist-tun", 'verb 5' if o['debug_output'] else "verb 3",
             f"max-clients {config['max_clients']}", f"keepalive {config['keepalive']['interval']} {config['keepalive']['timeout']}",
             f"management {runtime / (ident + '.sock')} unix"]
    for directive, name in (("ca", "ca.crt"), ("cert", "server.crt"), ("key", "server.key"), ("crl-verify", "crl.pem")):
        lines.append(f"{directive} {name}")
    for route in config["allowed_destinations"]:
        dest = ipaddress.ip_network(route)
        lines.append(f'push "route {dest.network_address} {dest.netmask}"' if dest.version == 4 else f'push "route-ipv6 {dest}"')
    for dns in config["dns_servers"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    return "\n".join(lines + extra_server_lines(config)) + "\n"


def materialize(files, directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    for name, content in files.items():
        atomic_write(directory / name, content.encode())
    return directory / "server.conf"
