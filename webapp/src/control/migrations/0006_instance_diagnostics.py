from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0005_daemon')]
    operations = [migrations.AddField(model_name='instance', name='diagnostics',
                                     field=models.JSONField(default=dict, blank=True))]
