"""Strict, deliberately small configuration contract."""

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID


class Invalid(ValueError):
    def __init__(self, message, code='invalid_configuration'):
        super().__init__(message)
        self.code = code
        self.instance_id = None


class Conflict(ValueError):
    pass


def fields(value, required, optional=()):
    if not isinstance(value, dict) or set(value) - set(required) - set(optional) or set(required) - set(value):
        raise Invalid("Missing or unsupported fields")


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Invalid("Integer outside permitted range")
    return value


def instance_id(value):
    try:
        if str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise Invalid("Instance ID must be a canonical UUID") from None
    return value


def interface(value):
    return "iv" + value.replace("-", "")[:12]


def ipv4_network(value):
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except (ValueError, TypeError):
        raise Invalid("Expected a canonical IPv4 network") from None
    if not isinstance(value, str) or str(net) != value:
        raise Invalid("Expected a canonical IPv4 network")
    return net


def validate(value, ports):
    fields(value, ("revision", "desired_state"), ("config", "restart_id"))
    integer(value["revision"], 1, 2**53 - 1)
    if value["desired_state"] not in ("running", "stopped", "deleted"):
        raise Invalid("Invalid desired_state")
    if "restart_id" in value:
        instance_id(value["restart_id"])
    if value["desired_state"] == "deleted":
        if "config" in value or "restart_id" in value:
            raise Invalid("Deletion must contain only revision and desired_state")
        return value
    c = value.get("config")
    from .options import DEFAULTS, validate_options, pools, overlaps
    fields(c, ("port", "subnet", "allowed_destinations", "dns_servers", "max_clients", "keepalive", "pki"), (*DEFAULTS, 'devices'))
    try:
        validate_options(c)
    except ValueError as exc:
        raise Invalid(str(exc)) from None
    if integer(c["port"], 1024, 65535) not in ports:
        raise Invalid("UDP port is outside the configured publication range")
    subnet = ipv4_network(c["subnet"])
    if not any(subnet.subnet_of(ipaddress.IPv4Network(n)) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or not 16 <= subnet.prefixlen <= 28:
        raise Invalid("VPN subnet must be private IPv4 with prefix /16 through /28")
    capacity = min(subnet.num_addresses - 3, 1024)
    integer(c["max_clients"], 1, capacity)
    if not isinstance(c["allowed_destinations"], list) or len(c["allowed_destinations"]) > 32:
        raise Invalid("At most 32 destinations are permitted")
    for route in c["allowed_destinations"]:
        try:
            net = ipaddress.ip_network(route, strict=True)
        except (ValueError, TypeError):
            raise Invalid('Expected a canonical destination network') from None
        if str(net) != route or (net.version == 6 and not c.get('enable_ipv6', False)):
            raise Invalid('IPv6 destinations require Enable IPv6')
        if net.prefixlen == 0 or any(overlaps(net, p) for p in pools(c)) or any(overlaps(net, ipaddress.ip_network(n)) for n in ("127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "0.0.0.0/8", '::/128', '::1/128', 'fe80::/10', 'ff00::/8')):
            raise Invalid("Unsafe or overlapping destination")
    if not isinstance(c["dns_servers"], list) or len(c["dns_servers"]) > 4:
        raise Invalid("At most four DNS servers are permitted")
    for dns in c["dns_servers"]:
        try:
            addr = ipaddress.ip_address(dns)
        except (ValueError, TypeError):
            raise Invalid("Invalid IPv4 DNS server") from None
        if str(addr) != dns or not any(addr.version == ipaddress.ip_network(n).version and addr in ipaddress.ip_network(n) for n in c["allowed_destinations"]):
            raise Invalid("DNS servers must be within allowed destinations")
    fields(c["keepalive"], ("interval", "timeout"))
    integer(c["keepalive"]["interval"], 5, 120)
    integer(c["keepalive"]["timeout"], 15, 600)
    if c["keepalive"]["timeout"] < 3 * c["keepalive"]["interval"]:
        raise Invalid("Keepalive timeout must be at least three intervals")
    fields(c["pki"], ("ca_cert", "server_cert", "server_key", "crl"), ('dh_params', 'tls_auth'))
    for pem in c["pki"].values():
        if not isinstance(pem, str) or not 1 <= len(pem) <= 65536:
            raise Invalid("Invalid PEM material size")
    return value


@dataclass(frozen=True)
class Settings:
    work: Path
    runtime: Path
    host: str
    port: int
    cert: str
    key: str
    ca: str
    client_id: str
    ports: frozenset
    peer_token: str = ''
    state_token: str = ''
    state: Path | None = None
    trust_generation: int = 1

    @classmethod
    def environment(cls):
        host, port = os.getenv("IANITORES_LISTEN", ":9443").rsplit(":", 1)
        low, high = map(int, os.getenv("IANITORES_ALLOWED_UDP_PORTS", "1194-1203").split("-"))
        if not 1024 <= low <= high <= 65535 or high - low > 255:
            raise Invalid("Invalid UDP port range")
        runtime = Path(os.getenv("IANITORES_RUNTIME_DIR", "/run/ianitores"))
        return cls(runtime / "instances",
                   Path(os.getenv("IANITORES_RUNTIME_DIR", "/run/ianitores")), host or "0.0.0.0", int(port),
                   '/var/lib/ianitores-daemon/server.crt', '/var/lib/ianitores-daemon/server.key',
                   '/var/lib/ianitores-daemon/control-ca.crt',
                   os.getenv("IANITORES_CONTROL_CLIENT_ID", "ianitores-webapp"), frozenset(range(low, high + 1)),
                   state=Path('/var/lib/ianitores-daemon/snapshots'))
