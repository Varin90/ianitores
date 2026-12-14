from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0018_daemonupdatestate')]
    operations = [
        migrations.AddField('daemonupdatestate', 'inventory', models.JSONField(default=dict)),
        migrations.AddField('daemonupdatestate', 'last_check_result', models.CharField(max_length=48, blank=True)),
        migrations.AddField('daemonupdatestate', 'last_install', models.DateTimeField(null=True)),
        migrations.CreateModel(name='UpdateJob', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('daemon', models.ForeignKey(on_delete=models.PROTECT, related_name='update_jobs', to='control.daemon')),
            ('job', models.UUIDField()),
            ('source', models.CharField(max_length=16)),
            ('actor', models.CharField(max_length=150, blank=True)),
            ('action', models.CharField(max_length=48)),
            ('revision', models.PositiveBigIntegerField(null=True)),
            ('digest', models.CharField(max_length=64, blank=True)),
            ('window', models.CharField(max_length=80, blank=True)),
            ('expires', models.DateTimeField(null=True)),
            ('stage', models.CharField(max_length=48)),
            ('attempts', models.PositiveIntegerField(default=0)),
            ('attempt', models.UUIDField(null=True)),
            ('created', models.DateTimeField(auto_now_add=True)),
            ('started', models.DateTimeField(null=True)),
            ('finished', models.DateTimeField(null=True)),
            ('evidence', models.JSONField(default=dict)),
            ('confirmed_at', models.DateTimeField(null=True)),
        ], options={'unique_together': {('daemon', 'job')},
                    'indexes': [models.Index(fields=['daemon', '-created'], name='spot_job_recent')]}),
        migrations.CreateModel(name='UpdateEvent', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('daemon', models.ForeignKey(on_delete=models.PROTECT, to='control.daemon')),
            ('sequence', models.PositiveBigIntegerField()),
            ('job', models.ForeignKey(on_delete=models.CASCADE, related_name='history', to='control.updatejob')),
            ('detail', models.JSONField()),
        ], options={'unique_together': {('daemon', 'sequence')}}),
        migrations.CreateModel(name='UpdatePackageChange', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('job', models.ForeignKey(on_delete=models.CASCADE, related_name='changes', to='control.updatejob')),
            ('name', models.CharField(max_length=128)),
            ('architecture', models.CharField(max_length=32)),
            ('before', models.CharField(max_length=256, null=True)),
            ('after', models.CharField(max_length=256, null=True)),
        ], options={'unique_together': {('job', 'name', 'architecture')}}),
    ]
