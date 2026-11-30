import django.db.models.deletion
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0001_initial')]
    operations = [
        migrations.AddField(
            model_name='logicallink',
            name='parent_device',
            field=models.ForeignKey(to='dcim.device', null=True, blank=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', help_text='Logical parent device, independent of LLDP verification status.'),
        ),
    ]
