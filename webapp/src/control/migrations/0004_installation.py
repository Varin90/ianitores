import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0003_controllerstate_instance_accepted_revision_and_more')]
    operations = [migrations.CreateModel(name='Installation', fields=[
        ('id', models.PositiveSmallIntegerField(default=1, primary_key=True, serialize=False)),
        ('identity', models.UUIDField(default=uuid.uuid4, editable=False)),
        ('version', models.PositiveSmallIntegerField(default=1)),
        ('salt', models.BinaryField()), ('wrapped_key', models.BinaryField()),
        ('encrypted_credentials', models.BinaryField()),
    ])]
