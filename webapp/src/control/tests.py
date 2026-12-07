import hashlib
import io
import json
from unittest.mock import patch
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.test import Client, TestCase
from django.urls import reverse

from . import bundles, services
from .crypto import decrypt
from .forms import InstanceForm, VPNGroupForm, VPNUserForm
from .models import AuditEvent, Bundle, ControlLock, DeviceCertificate, Instance, VPNGroup, VPNUser


def input_data(**overrides):
    return {"name": "Office Europe", "description": "Production VPN", "endpoint": "vpn.example.test", "port": 1194,
            "subnet": "10.88.0.0/24", "allowed_destinations": "192.168.50.0/24", "dns_servers": "192.168.50.53",
            "max_clients": 32, "keepalive_interval": 10, "keepalive_timeout": 60, **overrides}


class WebappTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        ControlLock.objects.get_or_create(pk=1)
        cls.admin = get_user_model().objects.create_superuser("administrator", password="a-test-password")
        cls.viewer = get_user_model().objects.create_user("viewer", password="a-test-password")
        cls.operator = get_user_model().objects.create_user("operator", password="a-test-password")
        cls.operator.groups.add(Group.objects.create(name="Operators"))

    def create_instance(self, **overrides):
        form = InstanceForm(input_data(**overrides))
        self.assertTrue(form.is_valid(), form.errors)
        return services.save_instance(self.admin, form.cleaned_data)

    def test_generated_files_manifest_pki_and_database_encryption(self):
        # Configuration generation must not contact a daemon or other service.
        with patch("socket.create_connection", side_effect=AssertionError("Unexpected network call")):
            instance = self.create_instance()
        bundle = instance.bundles.get()
        files = bundles.inspect(bundle)
        self.assertEqual(set(files), {"server.conf", "ca.crt", "server.crt", "server.key", "crl.pem"})
        self.assertEqual(instance.desired_state, "stopped")
        self.assertEqual(instance.observed_state, "unknown")
        self.assertIn("server 10.88.0.0 255.255.255.0\n", files["server.conf"])
        self.assertIn('push "route 192.168.50.0 255.255.255.0"', files["server.conf"])
        self.assertIn('push "dhcp-option DNS 192.168.50.53"', files["server.conf"])
        self.assertIn("key server.key\ncrl-verify crl.pem\n", files["server.conf"])
        for forbidden in ("daemon\n", "client-to-client", "plugin ", "up ", "down ", "script-security 2", "redirect-gateway", "<key>"):
            self.assertNotIn(forbidden, files["server.conf"])
        ca = x509.load_pem_x509_certificate(files["ca.crt"].encode())
        cert = x509.load_pem_x509_certificate(files["server.crt"].encode())
        cert.verify_directly_issued_by(ca)
        ca.verify_directly_issued_by(ca)
        crl = x509.load_pem_x509_crl(files["crl.pem"].encode())
        self.assertTrue(crl.is_signature_valid(ca.public_key()))
        key = serialization.load_pem_private_key(files["server.key"].encode(), password=None)
        public = lambda obj: obj.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(public(key.public_key()), public(cert.public_key()))
        self.assertNotIn(b"PRIVATE KEY", bytes(instance.encrypted_pki))
        self.assertNotIn(b"PRIVATE KEY", bytes(bundle.encrypted_files))
        self.assertNotIn("ca_key", files)
        for item in bundle.manifest["files"]:
            self.assertEqual(item["sha256"], hashlib.sha256(files[item["name"]].encode()).hexdigest())

    def test_invalid_settings_and_injection_rejected(self):
        for values in ({"endpoint": "vpn.test\nup /bin/sh"}, {"subnet": "10.88.0.1/24"},
                       {"allowed_destinations": "0.0.0.0/0"}, {"dns_servers": "8.8.8.8"},
                       {"subnet": "127.0.0.0/24"}, {"keepalive_timeout": 15}, {"port": 443},
                       {"subnet": "10.88.0.0/28", "max_clients": 32}):
            with self.subTest(values=values):
                self.assertFalse(InstanceForm(input_data(**values)).is_valid())

    def test_conflicting_reservations_and_tombstone(self):
        first = self.create_instance()
        for values in ({"name": "Other", "port": 1194, "subnet": "10.89.0.0/24"},
                       {"name": "Other", "port": 1195},
                       {"name": "Other", "port": 1195, "subnet": "10.89.0.0/24", "allowed_destinations": "10.88.0.0/24", "dns_servers": ""}):
            form = InstanceForm(input_data(**values))
            self.assertTrue(form.is_valid(), form.errors)
            with self.assertRaises(ValidationError):
                services.save_instance(self.admin, form.cleaned_data)
        services.instance_action(self.admin, first.id, "retire")
        first.refresh_from_db()
        self.assertIsNone(first.port)
        self.assertEqual(bundles.inspect(first.bundles.first()), {})
        with self.assertRaises(ValidationError):
            services.instance_action(self.admin, first.id, "start")
        second = self.create_instance(name="Replacement")
        self.assertNotEqual(first.id, second.id)

    def test_revision_and_desired_state_do_not_claim_application(self):
        instance = self.create_instance()
        for action in ("start", "restart", "stop", "renew-crl"):
            services.instance_action(self.admin, instance.id, action)
        instance.refresh_from_db()
        self.assertEqual(instance.revision, 5)
        self.assertEqual(instance.bundles.count(), 5)
        self.assertIsNone(instance.applied_revision)
        self.assertEqual(instance.observed_state, "unknown")
        self.assertIsNotNone(instance.restart_id)

    def test_profiles_require_grant_and_client_private_keys_are_not_saved(self):
        instance = self.create_instance()
        user = VPNUser.objects.create(name="Person")
        with self.assertRaises(ValidationError):
            services.issue_profile(self.admin, instance.id, user, "Laptop")
        group = VPNGroup.objects.create(name="Team")
        group.members.add(user)
        group.instances.add(instance)
        device, profile = services.issue_profile(self.admin, instance.id, user, "Laptop")
        self.assertIn("<key>\n-----BEGIN PRIVATE KEY-----", profile)
        self.assertIn(f"verify-x509-name server-{instance.id} name", profile)
        self.assertNotIn("PRIVATE KEY", device.certificate)
        stored = decrypt(instance.encrypted_pki)
        self.assertNotIn(profile.split("<key>\n")[1].split("\n</key>")[0], json.dumps(stored))
        self.assertEqual(DeviceCertificate.objects.count(), 1)

    def test_lost_final_grant_revokes_and_never_removes_previous_revocation(self):
        instance = self.create_instance()
        user = VPNUser.objects.create(name="Person")
        group = VPNGroup.objects.create(name="Team")
        group.members.add(user)
        group.instances.add(instance)
        extra = VPNGroup.objects.create(name="Extra access")
        extra.members.add(user)
        extra.instances.add(instance)
        device, _ = services.issue_profile(self.admin, instance.id, user, "Laptop")
        form = VPNGroupForm({"name": group.name, "members": [], "instances": [str(instance.id)]}, instance=group)
        self.assertTrue(form.is_valid(), form.errors)
        services.save_membership_form(self.admin, form, "vpn-group")
        device.refresh_from_db()
        self.assertIsNone(device.revoked_at)
        form = VPNUserForm({"name": user.name, "email": "", "enabled": False}, instance=user)
        self.assertTrue(form.is_valid(), form.errors)
        services.save_membership_form(self.admin, form, "vpn-user")
        device.refresh_from_db()
        self.assertIsNotNone(device.revoked_at)
        services.instance_action(self.admin, instance.id, "renew-crl")
        instance.refresh_from_db()
        files = bundles.inspect(instance.bundles.first())
        crl = x509.load_pem_x509_crl(files["crl.pem"].encode())
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(int(device.serial, 16)))

    def test_pages_escape_names_and_hide_private_keys(self):
        instance = self.create_instance(name="<script>alert(1)</script>")
        self.client.force_login(self.admin)
        for path in ("/", "/overview/", "/users/", "/groups/", "/activity/", "/administration/", "/instances/new/",
                     f"/instances/{instance.id}/?tab=status", f"/instances/{instance.id}/?tab=configuration",
                     f"/instances/{instance.id}/?tab=access", f"/instances/{instance.id}/?tab=certificates"):
            response = self.client.get(path, secure=True)
            self.assertEqual(response.status_code, 200, path)
            self.assertNotIn(b"-----BEGIN PRIVATE KEY-----", response.content)
            self.assertNotIn(b"<script>alert(1)</script>", response.content)
            self.assertEqual(response["Cache-Control"], "no-store")

    def test_roles_csrf_and_export_authorization(self):
        instance = self.create_instance()
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        self.assertEqual(strict.post("/instances/new/", input_data(), secure=True).status_code, 403)
        self.client.force_login(self.viewer)
        for method, path in (("get", "/instances/new/"), ("get", "/administration/"),
                             ("post", f"/instances/{instance.id}/bundle/"), ("post", f"/instances/{instance.id}/action/start/")):
            self.assertEqual(getattr(self.client, method)(path, secure=True).status_code, 403)
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get("/instances/new/", secure=True).status_code, 200)
        self.assertEqual(self.client.post(f"/instances/{instance.id}/bundle/", secure=True).status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.post(f"/instances/{instance.id}/bundle/", secure=True)
        self.assertEqual(response.status_code, 200)
        archive = zipfile.ZipFile(io.BytesIO(response.content))
        self.assertEqual(set(archive.namelist()), {"manifest.json", "server.conf", "ca.crt", "server.crt", "server.key", "crl.pem"})
        self.assertNotIn("ca.key", archive.namelist())

    def test_login_throttle_and_logout_requires_post(self):
        for _ in range(10):
            response = self.client.post("/login/", {"username": "viewer", "password": "wrong"}, secure=True)
            self.assertEqual(response.status_code, 200)
        response = self.client.post("/login/", {"username": "viewer", "password": "a-test-password"}, secure=True)
        self.assertEqual(response.status_code, 429)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get("/logout/", secure=True).status_code, 405)

    def test_administrator_cannot_demote_itself(self):
        with self.assertRaises(ValidationError):
            services.save_account(self.admin, {"username": self.admin.username, "enabled": True, "role": "viewer", "password": ""}, self.admin.pk)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_superuser)

    def test_tampered_manifest_is_rejected(self):
        instance = self.create_instance()
        bundle = instance.bundles.first()
        bundle.manifest["files"][0]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            bundles.inspect(bundle)

    def test_controller_sequences_observations_and_database_rollback_fence(self):
        from . import controller
        from .models import ControllerState
        from uuid import uuid4
        instance = self.create_instance()
        status = {"api_version": 2, "boot_id": str(uuid4()), "controller_id": None, "sequence": 0}
        sent = controller.snapshot(status)
        self.assertEqual(sent["instances"][0]["manifest"]["instance_id"], str(instance.id))
        report = {**status, "sequence": sent["sequence"], "controller_id": controller.identity(), "instances": [{
            "id": str(instance.id), "accepted_revision": 1, "applied_revision": 1, "observed_state": "stopped",
            "error": None, "observed_at": None}]}
        controller.observe(report, sent)
        instance.refresh_from_db()
        self.assertFalse(instance.pending)
        self.assertEqual(instance.accepted_revision, 1)
        with self.assertRaises(ValueError):
            controller.snapshot({**status, "sequence": sent["sequence"] + 10})
        self.assertEqual(ControllerState.objects.get().sequence, sent["sequence"])
        newer = controller.snapshot({**report, "instances": []})
        with self.assertRaises(ValueError):
            controller.observe(report, sent)
        self.assertGreater(newer["sequence"], sent["sequence"])
        controller.unavailable()
        instance.refresh_from_db()
        self.assertEqual(instance.observed_state, "unknown")
        self.assertTrue(instance.pending)

    def test_retirement_after_restart_generates_receiver_compatible_tombstone(self):
        instance = self.create_instance()
        for action in ("start", "restart", "retire"):
            services.instance_action(self.admin, instance.id, action)
        instance.refresh_from_db()
        manifest = instance.bundles.first().manifest
        self.assertIsNone(manifest["restart_id"])
        self.assertEqual(manifest["files"], [])
