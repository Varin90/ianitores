"""Container-local firewall rules, installed before starting each tunnel."""

import asyncio
import ipaddress
import json

from .config import Invalid, interface, ipv4_network
from .options import pools, overlaps


async def command(*args):
    proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 10)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        raise
    if proc.returncode:
        raise RuntimeError("Network command failed")
    return out


class Network:
    def __init__(self):
        self.rules = {}
        self.protected = []
        self.addresses = None
        self.discovery_error = False

    async def discover(self):
        protected = []
        for family in ('-4', '-6'):
            routes = json.loads(await command('/usr/sbin/ip', '-j', family, 'route', 'show', 'table', 'all'))
            protected += [ipaddress.ip_network(r['dst']) for r in routes
                               if r.get('dev', '').startswith(('eth', 'en')) and
                               not r.get('gateway') and r.get('dst') not in (None, 'default') and '/' in r['dst']]
        interfaces = json.loads(await command('/usr/sbin/ip', '-j', 'address', 'show'))
        self.addresses = {a['local'] for link in interfaces for a in link.get('addr_info', [])}
        self.protected = protected
        self.discovery_error = False

    def validate(self, config):
        if self.discovery_error:
            raise Invalid('Current attached networks could not be discovered')
        if any(overlaps(a, b) for a in pools(config) for b in self.protected):
            raise Invalid('VPN subnet overlaps an attached network', 'subnet_overlap')
        if not config.get('allow_attached_network_routing', False) and any(
                overlaps(ipaddress.ip_network(n), p) for n in config['allowed_destinations'] for p in self.protected):
            raise Invalid('Attached destination blocked; enable Allow Attached Network Routing or remove the destination',
                          'attached_network_routing_disabled')
        if config.get('bind_address') and self.addresses is not None and config['bind_address'] not in self.addresses:
            raise Invalid('Bind Address is not assigned to this daemon', 'bind_address_unavailable')

    async def install(self, ident, config):
        self.validate(config)
        await self.remove(ident)
        dev = interface(ident)
        self.rules[ident] = []
        try:
            for version, binary in ((4, '/usr/sbin/iptables'), (6, '/usr/sbin/ip6tables')):
                rules = [('filter', 'INPUT', ['-i', dev, '-j', 'DROP']),
                         ('filter', 'FORWARD', ['-i', dev, '-j', 'DROP']),
                         ('filter', 'FORWARD', ['-o', dev, '-j', 'DROP'])]
                pool = next((str(p) for p in pools(config) if p.version == version), None)
                if pool:
                    rules += [('filter', 'FORWARD', ['-o', dev, '-d', pool, '-m', 'conntrack',
                                                    '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'])]
                    for dest in config['allowed_destinations']:
                        if ipaddress.ip_network(dest).version == version:
                            rules += [('filter', 'FORWARD', ['-i', dev, '-s', pool, '-d', dest, '-j', 'ACCEPT']),
                                      ('nat', 'POSTROUTING', ['-s', pool, '-d', dest, '-j', 'MASQUERADE'])]
                    if config.get('inter_client_routing', False):
                        rules += [('filter', 'FORWARD', ['-i', dev, '-o', dev, '-s', pool, '-d', pool, '-j', 'ACCEPT'])]
                for table, chain, args in rules:
                    await command(binary, '-w', '5', '-t', table, '-I', chain, '1', *args)
                    self.rules[ident].append((binary, table, chain, args))
        except BaseException:
            await self.remove(ident)
            raise

    async def remove(self, ident):
        # Retain failed deletions so later cleanup can retry them.
        remaining = []
        for binary, table, chain, args in reversed(self.rules.get(ident, [])):
            try:
                await command(binary, '-w', '5', '-t', table, '-D', chain, *args)
            except Exception:
                remaining.append((binary, table, chain, args))
        self.rules[ident] = list(reversed(remaining))
        if remaining:
            raise RuntimeError("Firewall cleanup failed")
