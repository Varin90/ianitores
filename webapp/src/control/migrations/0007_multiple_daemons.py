import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def assign_existing(apps, schema_editor):
    Daemon = apps.get_model('control', 'Daemon')
    Instance = apps.get_model('control', 'Instance')
    State = apps.get_model('control', 'ControllerState')
    daemon = Daemon.objects.first()
    if daemon is None:
        daemon = Daemon.objects.create(name='Default daemon', origin=settings.DAEMON_URL)
    Instance.objects.update(daemon_id=daemon.id)
    state = State.objects.filter(pk=1).first()
    if state:
        daemon.sequence, daemon.observed_boot_id = state.sequence, state.boot_id
        daemon.last_contact, daemon.error = state.last_contact, state.error
        daemon.save()


class Migration(migrations.Migration):
    dependencies = [('control', '0006_instance_diagnostics')]
    operations = [
        migrations.RemoveField('daemon', 'slot'),
        migrations.AddField('daemon', 'sequence', models.PositiveBigIntegerField(default=0)),
        migrations.AddField('daemon', 'observed_boot_id', models.CharField(max_length=36, blank=True)),
        migrations.AddField('daemon', 'verified_address', models.GenericIPAddressField(null=True, blank=True)),
        migrations.AddField('daemon', 'last_contact', models.DateTimeField(null=True)),
        migrations.AddField('daemon', 'error', models.CharField(max_length=160, blank=True)),
        migrations.AddField('daemon', 'shutdown_confirmed', models.BooleanField(default=False)),
        migrations.AddField('daemon', 'externally_fenced', models.BooleanField(default=False)),
        migrations.AddField('daemon', 'generation', models.PositiveIntegerField(default=1)),
        migrations.AddField('daemon', 'trust_generation', models.PositiveIntegerField(default=1)),
        migrations.AddField('daemon', 'replaces', models.OneToOneField(null=True, blank=True,
            on_delete=django.db.models.deletion.PROTECT, related_name='replacement', to='control.daemon')),
        migrations.AddField('instance', 'daemon', models.ForeignKey(null=True,
            on_delete=django.db.models.deletion.PROTECT, related_name='instances', to='control.daemon')),
        migrations.RunPython(assign_existing, migrations.RunPython.noop),
        migrations.AlterField('instance', 'daemon', models.ForeignKey(
            on_delete=django.db.models.deletion.PROTECT, related_name='instances', to='control.daemon')),
        migrations.AlterField('instance', 'port', models.PositiveIntegerField(null=True)),
        migrations.AddConstraint('instance', models.UniqueConstraint(fields=['daemon', 'port'], name='unique_daemon_port')),
        migrations.DeleteModel('ControllerState'),
    ]
