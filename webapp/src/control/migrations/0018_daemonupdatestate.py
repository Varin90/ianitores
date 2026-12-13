import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0017_update_policy')]
    operations = [
        migrations.CreateModel(name='DaemonUpdateState', fields=[
            ('daemon', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, primary_key=True,
                related_name='spot', serialize=False, to='control.daemon')),
            ('enrollment', models.UUIDField()),
            ('generation', models.PositiveIntegerField()),
            ('cursor', models.PositiveBigIntegerField(default=0)),
            ('summary', models.JSONField(default=dict)),
            ('events', models.JSONField(default=list)),
            ('gap', models.BooleanField(default=False)),
            ('command', models.JSONField(null=True)),
            ('confirmed', models.UUIDField(null=True)),
            ('heartbeat', models.DateTimeField(null=True)),
            ('next_poll', models.DateTimeField(null=True)),
            ('error', models.CharField(blank=True, max_length=40)),
        ])
    ]
