from django.db import migrations


def seed_lock(apps, schema_editor):
    apps.get_model("control", "ControlLock").objects.using(schema_editor.connection.alias).get_or_create(pk=1)


class Migration(migrations.Migration):
    dependencies = [("control", "0001_initial")]
    operations = [migrations.RunPython(seed_lock, migrations.RunPython.noop)]
