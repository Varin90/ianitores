"""Advanced edit preservation, wire compatibility and safe delivery errors."""

from types import SimpleNamespace
from unittest.mock import patch
from django.test import TestCase
from django.urls import reverse
from django.contrib.auth import get_user_model
from .tests import input_data
from .forms import InstanceForm
from .models import ControlLock, VPNUser, VPNGroup, ControllerState
from . import services, bundles
from .controller import DeliveryError, unavailable
from .options import ipv6_pool


class ConfigurationTests(TestCase):
    def setUp(self):
        ControlLock.objects.get_or_create(pk=1)
        self.admin = get_user_model().objects.create_superuser('configuration-admin', password='configuration-test-password')

    def create(self, **values):
        form = InstanceForm(input_data(**values))
        self.assertTrue(form.is_valid(), form.errors)
        return services.save_instance(self.admin, form.cleaned_data)

    def test_collapsed_advanced_form_and_preserved_basic_only_edits(self):
        instance = self.create(tunnel_mtu=1400, encryption_cipher='AES-128-GCM', allow_attached_network_routing=True)
        self.client.force_login(self.admin)
        response = self.client.get(reverse('instance-edit', args=[instance.id]), secure=True)
        self.assertContains(response, '<summary class="button">Advanced Options</summary>', html=True)
        self.assertContains(response, '<details class="advanced-options">')
        form = InstanceForm.for_instance(instance, input_data(description='Updated basic setting'))
        self.assertTrue(form.is_valid(), form.errors)
        services.save_instance(self.admin, form.cleaned_data, instance.id)
        instance.refresh_from_db()
        self.assertEqual(instance.configuration['tunnel_mtu'], 1400)
        self.assertTrue(instance.configuration['allow_attached_network_routing'])
        form = InstanceForm.for_instance(instance, input_data(_advanced_present='1', tunnel_mtu=1400,
                                    encryption_cipher='AES-128-GCM', allow_multiple_devices='on'))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertFalse(form.cleaned_data['configuration']['allow_attached_network_routing'])

    def test_advanced_validation_and_error_reveal(self):
        for value in ({'protocol': 'tcp', 'fragment_mtu': 1300}, {'enable_ipv6': True, 'tunnel_mtu': 1200},
                      {'encryption_cipher': 'NONE'}, {'dns_search_domain': 'evil\npush route'},
                      {'hash_algorithm': 'MD5'}, {'max_devices': 0}):
            with self.subTest(value=value):
                form = InstanceForm(input_data(**value))
                self.assertFalse(form.is_valid())
                self.assertTrue(form.advanced_errors)

    def test_generated_dh_ipv6_tcp_and_matching_client_profile(self):
        instance = self.create(protocol='tcp', enable_ipv6=True, dh_param_bits=2048,
            encryption_cipher='AES-128-GCM', hash_algorithm='SHA256', dns_search_domain='office.internal',
            tunnel_mtu=1400, allowed_destinations='fd99::/64 192.168.50.0/24')
        files = bundles.inspect(instance.bundles.first())
        self.assertIn('BEGIN DH PARAMETERS', files['dh.pem'])
        text = files['server.conf']
        self.assertIn('proto tcp4-server', text)
        self.assertIn('server-ipv6 ' + str(ipv6_pool(instance.configuration)), text)
        self.assertIn('push "route-ipv6 fd99::/64"', text)
        self.assertIn('push "dhcp-option DOMAIN office.internal"', text)
        self.assertIn('data-ciphers AES-128-GCM\n', text)
        user = VPNUser.objects.create(name='Configuration user')
        group = VPNGroup.objects.create(name='Configuration access')
        group.members.add(user)
        group.instances.add(instance)
        _, profile = services.issue_profile(self.admin, instance.id, user, 'Laptop')
        self.assertTrue('proto tcp4-client' in profile)
        self.assertTrue('tun-mtu 1400' in profile)
        self.assertTrue('auth SHA256' in profile and '<tls-auth>' in profile)

    def test_device_policy_delivers_certificate_bound_user_map(self):
        instance = self.create(allow_multiple_devices=False)
        user = VPNUser.objects.create(name='Limited user')
        group = VPNGroup.objects.create(name='Limited access')
        group.members.add(user)
        group.instances.add(instance)
        device, _ = services.issue_profile(self.admin, instance.id, user, 'Laptop')
        instance.refresh_from_db()
        bundle = instance.bundles.first()
        self.assertEqual(bundle.manifest['network_policy']['devices'], {'device-' + str(device.id): str(user.id)})
        self.assertIn('management-client-auth', bundles.inspect(bundle)['server.conf'])

    def test_delivery_error_is_actionable_without_reflecting_remote_text(self):
        instance = self.create()
        unavailable(DeliveryError('attached_network_routing_disabled', instance.id))
        instance.refresh_from_db()
        self.assertIn('Allow Attached Network Routing', instance.runtime_error)
        self.assertIn('Attached destination', ControllerState.objects.get(pk=1).error)
        self.assertNotIn('private untrusted text', DeliveryError('private untrusted text').message)
