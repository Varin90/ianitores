"""Approved HTTPS origins and pinned, deployment-allowed destination addresses."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit
from django.conf import settings


def address_allowed(value):
    address = ipaddress.ip_address(value)
    if (address.is_link_local or address.is_multicast or address.is_unspecified or
            str(address) in {'100.100.100.200', 'fd00:ec2::254', '168.63.129.16'} or
            getattr(address, 'ipv4_mapped', None) is not None):
        return False
    return any(address.version == net.version and address in net for net in
               (ipaddress.ip_network(n.strip()) for n in settings.CONTROL_ALLOWED_NETWORKS.split(',')))


def approved_origin(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port or 443
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or
                parsed.password is not None or parsed.port == 0 or parsed.path or parsed.query or parsed.fragment or
                port not in {int(p) for p in settings.CONTROL_ALLOWED_PORTS.split(',')}):
            raise ValueError()
        try:
            ipaddress.ip_address(parsed.hostname)
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', parsed.hostname) or any(
                    not p or len(p) > 63 or p.startswith('-') or p.endswith('-') for p in parsed.hostname.split('.')):
                raise ValueError()
        else:
            if not address_allowed(parsed.hostname):
                raise ValueError()
        hostname = parsed.hostname.lower()
        return 'https://' + ('[' + hostname + ']' if ':' in hostname else hostname) + ':' + str(port)
    except (ValueError, TypeError):
        raise ValueError('Use an approved HTTPS origin, port and destination network.') from None


def resolve(value):
    parsed = urlsplit(approved_origin(value))
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(
        parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)})
    if not addresses or any(not address_allowed(address) for address in addresses):
        raise ValueError('Destination is outside approved networks')
    return parsed.hostname, parsed.port or 443, addresses[0]
