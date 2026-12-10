"""Form-to-daemon unit checks; run with configuration_unit.py (no VPN processes).

Both components must be on PYTHONPATH. The receiver, persistence and materializer
are real; only network discovery is replaced by a fixed local-address fixture.
"""

import asyncio
import json
from pathlib import Path
import tempfile

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control import controller, services
from control.forms import InstanceForm
from control.models import ControlLock, Instance, VPNGroup, VPNUser, Daemon
from ianitores_daemon.config import Settings
from ianitores_daemon.network import Network
from ianitores_daemon.openvpn import materialize
from ianitores_daemon.options import device_limit
from ianitores_daemon.supervisor import Supervisor


# Explicit coverage checklist: every editable field has an assertion below at
# these outputs. Guard against silently forgetting fields added to the form.
FIELD_OUTPUTS = {
    'daemon': 'assignment',
    'name': 'metadata', 'description': 'metadata', 'endpoint': 'profile',
    'port': 'policy/server/profile', 'subnet': 'policy/server',
    'allowed_destinations': 'policy/server', 'dns_servers': 'policy/server',
    'max_clients': 'policy/server', 'keepalive_interval': 'policy/server',
    'keepalive_timeout': 'policy/server', 'protocol': 'policy/server/profile',
    'bind_address': 'policy/server', 'enable_ipv6': 'policy/server',
    'dh_param_bits': 'policy/server/material',
    'encryption_cipher': 'policy/server/profile', 'hash_algorithm': 'policy/server/profile/material',
    'dns_search_domain': 'policy/server', 'tunnel_mtu': 'policy/server/profile',
    'mss_mtu': 'policy/server', 'fragment_mtu': 'policy/server',
    'allow_multiple_devices': 'policy/admission', 'max_devices': 'policy/admission',
    'debug_output': 'policy/server', 'block_outside_dns': 'policy/server',
    'inter_client_routing': 'policy', 'multihome': 'policy/server',
    'allow_attached_network_routing': 'policy',
}
SWITCHES = ('enable_ipv6', 'allow_multiple_devices', 'debug_output',
            'block_outside_dns', 'inter_client_routing', 'multihome',
            'allow_attached_network_routing')
VALUES = {
    'name': 'Propagation VPN', 'description': 'Explicit field delivery fixture',
    'endpoint': 'delivery.example.test', 'port': 1197, 'subnet': '10.91.0.0/24',
    'allowed_destinations': '192.168.71.0/24\n192.168.72.0/24',
    'dns_servers': '192.168.71.53 192.168.72.54', 'max_clients': 47,
    'keepalive_interval': 17, 'keepalive_timeout': 85,
    'protocol': 'udp', 'bind_address': '192.0.2.10', 'dh_param_bits': 2048,
    'encryption_cipher': 'AES-128-GCM', 'hash_algorithm': 'SHA256',
    'dns_search_domain': 'delivery.internal', 'tunnel_mtu': 1400,
    'mss_mtu': 1250, 'fragment_mtu': 1300, 'max_devices': 2,
}


class ConfigurationDeliveryTests(TestCase):
    def setUp(self):
        ControlLock.objects.get_or_create(pk=1)
        self.admin = get_user_model().objects.create_superuser('delivery-admin', password='delivery-test-password')
        self.client.force_login(self.admin)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        settings = Settings(self.root / 'work', Path('/run/ianitores'), '', 0,
                            '', '', '', 'unit-owner', frozenset(range(1194, 1204)))
        network = Network()
        network.addresses = {'192.0.2.10'}
        self.daemon = Supervisor(settings, network)
        self.instance = None
        self.daemon_record = Daemon.objects.get()

    def submit(self, enabled, **overrides):
        data = {**VALUES, '_advanced_present': '1', **overrides}
        # Browsers omit unchecked checkboxes; do not send Python False strings.
        data.update({field: 'on' for field in SWITCHES if enabled})
        path = (reverse('instance-edit', args=[self.instance.id]) if self.instance
                else '/instances/new/')
        response = self.client.post(path, data, secure=True)
        self.assertEqual(response.status_code, 302, 'Configuration form rejected fixture')
        self.instance = Instance.objects.get()
        self.assertEqual(self.instance.daemon_id, self.daemon_record.pk)
        user, _ = VPNUser.objects.get_or_create(name='Delivery user')
        group, _ = VPNGroup.objects.get_or_create(name='Delivery access')
        group.members.add(user)
        group.instances.add(self.instance)
        _, profile = services.issue_profile(self.admin, self.instance.id, user, 'Delivery device')
        self.instance.refresh_from_db()
        # Serialize as the transport does; no fixture-generated replacement bundle.
        sent = json.loads(json.dumps(controller.snapshot(self.daemon.report())))
        self.assertTrue(asyncio.run(self.daemon.accept_snapshot(sent)))
        saved = json.loads((self.daemon.store.path / 'snapshot.json').read_text())['snapshot']
        self.assertEqual(saved['sequence'], sent['sequence'])
        entry, = saved['instances']
        self.assertEqual(entry['manifest']['instance_id'], str(self.instance.id))
        policy = entry['manifest']['network_policy']
        accepted = self.daemon.desired[str(self.instance.id)]['config']
        for key, value in policy.items():
            # Never include private material in assertion diagnostics.
            with self.subTest(accepted_policy_field=key):
                self.assertEqual(accepted[key], value)
        directory = self.root / 'materialized'
        config = materialize(self.daemon.files[str(self.instance.id)], directory)
        lines = config.read_text().splitlines()
        self.assertEqual(lines, entry['files']['server.conf'].splitlines())
        for name in ('ca.crt', 'server.crt', 'server.key', 'crl.pem', 'dh.pem', 'tls-auth.key'):
            self.assertTrue((directory / name).is_file(), name)
            self.assertEqual((directory / name).stat().st_mode & 0o777, 0o600, name)
        return policy, lines, profile.splitlines()

    def check_fields(self, enabled, protocol='udp', **overrides):
        policy, lines, profile = self.submit(enabled, protocol=protocol, **overrides)
        self.assertEqual(self.instance.name, 'Propagation VPN')
        self.assertEqual(self.instance.description, 'Explicit field delivery fixture')
        self.assertTrue('remote delivery.example.test 1197' in profile, 'Client endpoint/port')
        expected = {
            'port': 1197, 'subnet': '10.91.0.0/24',
            'allowed_destinations': ['192.168.71.0/24', '192.168.72.0/24'],
            'dns_servers': ['192.168.71.53', '192.168.72.54'], 'max_clients': 47,
            'keepalive': {'interval': 17, 'timeout': 85}, 'protocol': protocol,
            'bind_address': '192.0.2.10', 'dh_param_bits': 2048,
            'encryption_cipher': 'AES-128-GCM', 'hash_algorithm': 'SHA256',
            'dns_search_domain': 'delivery.internal', 'tunnel_mtu': 1400,
            'mss_mtu': 1250 if protocol == 'udp' else None,
            'fragment_mtu': 1300 if protocol == 'udp' else None, 'max_devices': 2,
            **{field: enabled for field in SWITCHES},
        }
        expected.update({key: None if value == '' else value for key, value in overrides.items()})
        for field, value in expected.items():
            with self.subTest(field=field, enabled=enabled):
                self.assertEqual(policy[field], value)
        for line in ('port 1197', 'server 10.91.0.0 255.255.255.0', 'max-clients 47',
                     'keepalive 17 85', 'local 192.0.2.10', 'dh dh.pem', 'tls-groups ffdhe2048',
                     'data-ciphers AES-128-GCM', 'auth SHA256', 'tls-auth tls-auth.key 0',
                     'push "route 192.168.71.0 255.255.255.0"',
                     'push "route 192.168.72.0 255.255.255.0"',
                     'push "dhcp-option DNS 192.168.71.53"', 'push "dhcp-option DNS 192.168.72.54"',
                     'push "dhcp-option DOMAIN delivery.internal"', 'tun-mtu 1400', 'push "tun-mtu 1400"'):
            self.assertIn(line, lines)
        self.assertIn('proto ' + ('udp4' if protocol == 'udp' else 'tcp4-server'), lines)
        for line in ('proto ' + ('udp4' if protocol == 'udp' else 'tcp4-client'),
                     'data-ciphers AES-128-GCM', 'auth SHA256', 'tun-mtu 1400', '<tls-auth>'):
            self.assertTrue(line in profile, 'Client directive: ' + line)
        for line, present in {
            'server-ipv6 fd42:a5b::/64': enabled,
            'verb 5': enabled, 'verb 3': not enabled,
            'push "block-outside-dns"': enabled, 'multihome': enabled,
            'mssfix 1250': protocol == 'udp', 'push "mssfix 1250"': protocol == 'udp',
            'fragment 1300': protocol == 'udp', 'push "fragment 1300"': protocol == 'udp',
            'management-client-auth': not enabled or policy['max_devices'] is not None,
        }.items():
            with self.subTest(directive=line, enabled=enabled):
                self.assertEqual(line in lines, present)
        self.assertEqual(device_limit(self.daemon.desired[str(self.instance.id)]['config']),
                         policy['max_devices'] if enabled else 1)
        # Routing switches are firewall policy, never invented OpenVPN directives.
        for forbidden in ('client-to-client', 'inter-client-routing', 'allow-attached-network-routing'):
            self.assertNotIn(forbidden, lines)

    def test_field_checklist_covers_the_form(self):
        self.assertEqual(set(InstanceForm.base_fields), set(FIELD_OUTPUTS))
        self.assertEqual(set(VALUES) | set(SWITCHES) | {'daemon'}, set(FIELD_OUTPUTS))

    def test_udp_every_field_and_checkbox_on_off_on(self):
        for enabled in (True, False, True):
            self.check_fields(enabled)

    def test_tcp_and_unlimited_multiple_devices(self):
        # UDP-only fields must be blank; explicit TCP exercises the select value
        # which differs from its default. Empty cap removes admission directives.
        self.check_fields(False, protocol='tcp', mss_mtu='', fragment_mtu='')
        self.check_fields(True, max_devices='')
