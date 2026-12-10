"""Preserve the existing registration and security history during schema upgrade."""
from uuid import uuid4
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase
from django.utils import timezone


class DaemonMigrationTests(TransactionTestCase):
    def test_existing_singleton_assignment_and_sequence_are_preserved(self):
        old = [('control', '0006_instance_diagnostics')]
        new = [('control', '0007_multiple_daemons')]
        executor = MigrationExecutor(connection)
        latest = executor.loader.graph.leaf_nodes()
        executor.migrate(old)
        try:
            apps = executor.loader.project_state(old).apps
            Daemon = apps.get_model('control', 'Daemon')
            Instance = apps.get_model('control', 'Instance')
            State = apps.get_model('control', 'ControllerState')
            Bundle = apps.get_model('control', 'Bundle')
            Daemon.objects.all().delete()
            node = Daemon.objects.create(name='Existing', origin='https://existing:9443',
                provisioned=True, encrypted_identity=b'encrypted-identity', enrollment_id=uuid4(), boot_id=uuid4())
            State.objects.create(pk=1, sequence=47, boot_id=str(node.boot_id), last_contact=timezone.now(), error='Retained state')
            instance = Instance.objects.create(name='Existing VPN', endpoint='vpn.example.test', port=None,
                configuration={'port': 1194}, desired_state='deleted', revision=9, encrypted_pki=b'encrypted-pki',
                certificate_expires=timezone.now(), crl_expires=timezone.now(), accepted_revision=9)
            Bundle.objects.create(instance=instance, revision=9, manifest={'desired_state': 'deleted'}, encrypted_files=b'encrypted-files')
            executor = MigrationExecutor(connection)
            executor.migrate(new)
            apps = executor.loader.project_state(new).apps
            migrated = apps.get_model('control', 'Daemon').objects.get(pk=node.pk)
            assigned = apps.get_model('control', 'Instance').objects.get(pk=instance.pk)
            self.assertEqual(migrated.sequence, 47)
            self.assertEqual(migrated.observed_boot_id, str(node.boot_id))
            self.assertEqual(migrated.error, 'Retained state')
            self.assertTrue(migrated.provisioned)
            self.assertTrue(bytes(migrated.encrypted_identity) == b'encrypted-identity')
            self.assertEqual(assigned.daemon_id, node.pk)
            self.assertEqual(assigned.accepted_revision, 9)
            self.assertEqual(assigned.desired_state, 'deleted')
            self.assertTrue(bytes(assigned.encrypted_pki) == b'encrypted-pki')
            self.assertEqual(assigned.bundles.get().revision, 9)
        finally:
            MigrationExecutor(connection).migrate(latest)
