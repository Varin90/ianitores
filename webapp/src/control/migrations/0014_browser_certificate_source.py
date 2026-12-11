from django.db import migrations, models
import django.utils.timezone


class Migration(migrations.Migration):
    dependencies = [('control', '0013_credential_observations')]
    operations = [
        migrations.AddField('credentialrollout', 'previous_browser_trust', models.TextField(blank=True)),
        migrations.AddField('credentialrollout', 'replacement_browser_trust', models.TextField(blank=True)),
        migrations.CreateModel(name='BrowserCertificateSource', fields=[
            ('id', models.PositiveSmallIntegerField(default=1, editable=False, primary_key=True, serialize=False)),
            ('mode', models.CharField(max_length=16, default='internal', choices=[('internal', 'Internally managed'), ('upload', 'Upload bundle'), ('path', 'Configured path')])),
            ('certificate_path', models.CharField(max_length=512, blank=True)),
            ('key_path', models.CharField(max_length=512, blank=True)),
            ('fingerprint', models.CharField(max_length=64, blank=True)),
            ('error_code', models.CharField(max_length=48, blank=True)),
            ('last_checked', models.DateTimeField(null=True)),
            ('next_check', models.DateTimeField(default=django.utils.timezone.now)),
        ]),
    ]
