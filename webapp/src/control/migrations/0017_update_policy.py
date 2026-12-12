import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0016_vpnuser_deletion')]

    operations = [
        migrations.CreateModel(
            name='UpdatePolicy',
            fields=[
                ('scope', models.CharField(max_length=36, primary_key=True, serialize=False)),
                ('revision', models.PositiveBigIntegerField(default=0)),
                ('settings', models.JSONField(null=True)),
                ('acknowledged', models.PositiveBigIntegerField(null=True)),
                ('acknowledged_hash', models.CharField(blank=True, max_length=64)),
                ('ceiling', models.CharField(blank=True, max_length=12)),
                ('next_window', models.DateTimeField(null=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('daemon', models.OneToOneField(null=True, on_delete=django.db.models.deletion.PROTECT,
                                                related_name='update_policy', to='control.daemon')),
            ]),
        migrations.CreateModel(
            name='UpdateGrant',
            fields=[
                ('job', models.UUIDField(primary_key=True, serialize=False)),
                ('generation', models.PositiveIntegerField()),
                ('revision', models.PositiveBigIntegerField()),
                ('group', models.CharField(max_length=48)),
                ('active_group', models.CharField(max_length=48, null=True, unique=True)),
                ('expires', models.DateTimeField()),
                ('released', models.DateTimeField(null=True)),
                ('daemon', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='control.daemon')),
            ]),
    ]
