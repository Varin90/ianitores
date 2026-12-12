"""Typed optional policy. Wire-equivalent copy lives in the management component."""

import ipaddress
import re

DEFAULTS = {
    'protocol': 'udp', 'bind_address': '', 'enable_ipv6': False,
    'dh_param_bits': 0, 'encryption_cipher': 'default', 'hash_algorithm': 'default',
    'dns_search_domain': '', 'tunnel_mtu': None, 'mss_mtu': None, 'fragment_mtu': None,
    'allow_multiple_devices': True, 'max_devices': None, 'debug_output': False,
    'block_outside_dns': False, 'inter_client_routing': False, 'multihome': False,
    'allow_attached_network_routing': False,
}
CIPHERS = ('AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305')


def options(config):
    return {key: config.get(key, default) for key, default in DEFAULTS.items()}


def ipv6_pool(config):
    value = int(ipaddress.IPv4Network(config['subnet']).network_address)
    return ipaddress.IPv6Network(f'fd42:{value >> 16:x}:{value & 65535:x}::/64')


def pools(config):
    return [ipaddress.ip_network(config['subnet'])] + ([ipv6_pool(config)] if config.get('enable_ipv6', False) else [])


def overlaps(first, second):
    return first.version == second.version and first.overlaps(second)


def device_limit(config):
    return 1 if not config.get('allow_multiple_devices', True) else config.get('max_devices')


class OptionError(ValueError):
    def __init__(self, field, message):
        self.field = field
        super().__init__(message)


def validate_options(config):
    o = options(config)
    if o['protocol'] not in ('udp', 'tcp'):
        raise ValueError('Protocol must be UDP or TCP.')
    for key in ('enable_ipv6', 'allow_multiple_devices', 'debug_output', 'block_outside_dns',
                'inter_client_routing', 'multihome', 'allow_attached_network_routing'):
        if type(o[key]) is not bool:
            raise ValueError('Advanced switches must be boolean values.')
    if o['bind_address']:
        try:
            address = ipaddress.IPv4Address(o['bind_address'])
            if str(address) != o['bind_address'] or address.is_multicast:
                raise ValueError()
        except (ValueError, TypeError):
            raise OptionError('bind_address', 'Bind Address must be a canonical local IPv4 address.') from None
    elif o['bind_address'] != '':
        raise ValueError('Bind Address must be a string.')
    if type(o['dh_param_bits']) is not int or o['dh_param_bits'] not in (0, 2048, 3072, 4096):
        raise ValueError('DH size must be automatic, 2048, 3072 or 4096.')
    if o['encryption_cipher'] not in ('default', *CIPHERS):
        raise ValueError('Unsupported encryption cipher.')
    if o['hash_algorithm'] not in ('default', 'SHA256', 'SHA384', 'SHA512'):
        raise ValueError('Unsupported authentication digest.')
    domain = o['dns_search_domain']
    if not isinstance(domain, str) or len(domain) > 253 or (domain and
            any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', p) for p in domain.split('.'))):
        raise OptionError('dns_search_domain', 'Enter a valid DNS search domain.')
    for key, low, high in (('tunnel_mtu', 576, 1500), ('mss_mtu', 576, 1500),
                           ('fragment_mtu', 576, 1500), ('max_devices', 1, 1024)):
        value = o[key]
        if value is not None and (type(value) is not int or not low <= value <= high):
            raise ValueError('MTU or device limit is outside the permitted range.')
    if o['enable_ipv6'] and o['tunnel_mtu'] is not None and o['tunnel_mtu'] < 1280:
        raise OptionError('tunnel_mtu', 'IPv6 requires a tunnel MTU of at least 1280.')
    if o['protocol'] == 'tcp' and (o['fragment_mtu'] is not None or o['mss_mtu'] is not None or o['multihome']):
        field = 'fragment_mtu' if o['fragment_mtu'] is not None else 'mss_mtu' if o['mss_mtu'] is not None else 'multihome'
        raise OptionError(field, 'Fragment MTU, MSS MTU and Multihome require UDP transport.')
    if o['mss_mtu'] and o['fragment_mtu'] and o['mss_mtu'] > o['fragment_mtu']:
        raise OptionError('mss_mtu', 'MSS MTU must not exceed Fragment MTU.')
    if o['block_outside_dns'] and not config['dns_servers']:
        raise OptionError('block_outside_dns', 'Block Outside DNS requires a reachable DNS server.')
    devices = config.get('devices', {})
    if not isinstance(devices, dict) or len(devices) > 4096:
        raise ValueError('Invalid device authorization map.')
    from uuid import UUID
    for name, user in devices.items():
        try:
            if not isinstance(name, str) or not name.startswith('device-') or str(UUID(name[7:])) != name[7:] or str(UUID(user)) != user:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ValueError('Invalid device authorization identity.') from None
    return o


def extra_server_lines(config):
    o = options(config)
    lines = []
    if o['bind_address']:
        lines.append('local ' + o['bind_address'])
    if o['enable_ipv6']:
        lines.append('server-ipv6 ' + str(ipv6_pool(config)))
    if o['hash_algorithm'] != 'default':
        lines += ['auth ' + o['hash_algorithm'], 'tls-auth tls-auth.key 0']
    if o['dh_param_bits']:
        lines.append('tls-groups ffdhe' + str(o['dh_param_bits']))
    if o['dns_search_domain']:
        lines.append('push "dhcp-option DOMAIN ' + o['dns_search_domain'] + '"')
    for key, directive in (('tunnel_mtu', 'tun-mtu'), ('mss_mtu', 'mssfix'), ('fragment_mtu', 'fragment')):
        if o[key] is not None:
            lines += [f'{directive} {o[key]}']
            lines += [f'push "{directive} {o[key]}"']
    if o['block_outside_dns']:
        lines.append('push "block-outside-dns"')
    if o['multihome']:
        lines.append('multihome')
    # Do not use client-to-client: inter-client packets must pass our firewall.
    if device_limit(config) is not None:
        lines += ['management-client-auth', 'auth-user-pass-optional', 'management-hold']
    return lines
