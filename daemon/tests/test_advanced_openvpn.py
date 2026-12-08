"""Real OpenVPN acceptance of advanced transport, IPv6 and per-user admission."""

import asyncio
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from uuid import uuid4

from fixtures import PKI, desired, deliver
from test_daemon import until
from ianitores_daemon.config import Settings
from ianitores_daemon.network import Network, command
from ianitores_daemon.options import ipv6_pool
from ianitores_daemon.supervisor import Supervisor


@unittest.skipUnless(os.getenv('IANITORES_TEST_OPENVPN') == '1', 'requires TUN and NET_ADMIN')
class AdvancedOpenVPNTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'run').mkdir(mode=0o700)
        self.settings = Settings(self.root / 'work', self.root / 'run', '', 0, '', '', '', 'owner', frozenset(range(1194, 1204)))
        self.network = Network()
        await self.network.discover()
        self.supervisor = Supervisor(self.settings, self.network)
        self.ident = str(uuid4())
        self.ca = PKI()
        self.body = desired(self.ca.material())
        self.clients = []

    async def asyncTearDown(self):
        for process in self.clients:
            if process.returncode is None:
                process.terminate()
            await process.communicate()
        await self.supervisor.close()
        self.temp.cleanup()

    async def start(self):
        await deliver(self.supervisor, self.ident, self.body)
        self.supervisor.task = asyncio.create_task(self.supervisor.run())
        await until(lambda: self.supervisor.status(self.ident)['observed_state'] == 'running', 25)

    def credentials(self, name):
        cert, key = self.ca.issue(name)
        for suffix, value in (('.crt', self.ca.pem(cert)), ('.key', self.ca.private(key))):
            (self.root / (name + suffix)).write_text(value)
        (self.root / 'ca.crt').write_text(self.ca.pem(self.ca.ca))

    async def connect(self, name, success=True):
        proto = 'tcp4-client' if self.body['config'].get('protocol') == 'tcp' else 'udp4'
        process = await asyncio.create_subprocess_exec('/usr/sbin/openvpn', '--client', '--proto', proto,
            '--remote', '127.0.0.1', '1194', '--dev', 'client' + name[-6:], '--dev-type', 'tun',
            '--ifconfig-noexec', '--route-noexec', '--route-nopull', '--disable-dco',
            '--ca', str(self.root / 'ca.crt'), '--cert', str(self.root / (name + '.crt')),
            '--key', str(self.root / (name + '.key')), '--remote-cert-tls', 'server', '--verb', '3',
            *(['--explicit-exit-notify', '1'] if proto == 'udp4' else []),
            *(['--auth', self.body['config']['hash_algorithm'], '--tls-auth', str(self.root / 'tls-auth.key'), '1'] if self.body['config'].get('hash_algorithm', 'default') != 'default' else []),
            *(['--tls-groups', 'ffdhe' + str(self.body['config']['dh_param_bits'])] if self.body['config'].get('dh_param_bits') else []),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        self.clients.append(process)
        async def watch():
            tail = b''
            while chunk := await process.stdout.read(4096):
                tail = (tail + chunk)[-8192:]
                if b'Initialization Sequence Completed' in tail:
                    return True
                if b'AUTH_FAILED' in tail:
                    return False
            return False
        self.assertEqual(await asyncio.wait_for(watch(), 15), success)
        return process

    async def test_tcp_ipv6_dh_cipher_and_diagnostics(self):
        params = subprocess.run(['/usr/bin/openssl', 'genpkey', '-genparam', '-algorithm', 'DH',
                                 '-pkeyopt', 'group:ffdhe2048'], capture_output=True, check=True).stdout.decode()
        c = self.body['config']
        c.update(protocol='tcp', bind_address='127.0.0.1', enable_ipv6=True, dh_param_bits=2048, encryption_cipher='AES-128-GCM',
                 hash_algorithm='SHA256', tunnel_mtu=1400, dns_search_domain='office.internal', debug_output=True)
        c['pki']['dh_params'] = params
        raw = os.urandom(256).hex()
        c['pki']['tls_auth'] = '-----BEGIN OpenVPN Static key V1-----\n' + '\n'.join(raw[i:i+32] for i in range(0, len(raw), 32)) + '\n-----END OpenVPN Static key V1-----\n'
        (self.root / 'tls-auth.key').write_text(c['pki']['tls_auth'])
        self.credentials('advanced-client')
        await self.start()
        await self.connect('advanced-client')
        import json
        addresses = json.loads(await command('ip', '-j', '-6', 'addr', 'show', 'dev', 'iv' + self.ident.replace('-', '')[:12]))
        import ipaddress
        self.assertTrue(any(ipaddress.ip_address(a['local']) in ipv6_pool(c) for a in addresses[0]['addr_info']))
        self.assertGreater(self.supervisor.status(self.ident)['diagnostics']['output_bytes'], 0)

    async def test_simultaneous_device_limit_and_release(self):
        first, second = 'device-' + str(uuid4()), 'device-' + str(uuid4())
        for name in (first, second):
            self.credentials(name)
        user = str(uuid4())
        self.body['config'].update(allow_multiple_devices=False, devices={first: user, second: user}, debug_output=True)
        await self.start()
        one = await self.connect(first)
        rejected = await self.connect(second, success=False)
        self.assertEqual(self.supervisor.status(self.ident)['diagnostics']['denied_connections'], 1)
        rejected.terminate()
        await rejected.communicate()
        one.terminate()
        await one.communicate()
        await until(lambda: self.supervisor.status(self.ident)['diagnostics'].get('active_connections') == 0, 35)
        await self.connect(second)

    async def test_max_devices_two_rejects_third_for_same_user(self):
        names = ['device-' + str(uuid4()) for _ in range(3)]
        for name in names:
            self.credentials(name)
        user = str(uuid4())
        self.body['config'].update(allow_multiple_devices=True, max_devices=2,
                                  devices={name: user for name in names}, debug_output=True)
        await self.start()
        await self.connect(names[0])
        await self.connect(names[1])
        await self.connect(names[2], success=False)
        self.assertEqual(self.supervisor.status(self.ident)['diagnostics']['active_connections'], 2)
