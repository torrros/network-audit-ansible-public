from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0004_topology_hidden_link')]
    operations = [
        migrations.RemoveConstraint(model_name='configsnapshot', name='l2top_config_uniq_sha'),
        migrations.AddField(model_name='configsnapshot', name='raw_config',
                            field=models.TextField(blank=True, default='', editable=False)),
        migrations.AlterModelOptions(name='configsnapshot', options={
            'ordering': ['-collected_at', '-pk'],
            'permissions': [('view_raw_config', 'Can view original switch configuration')],
        }),
        migrations.AddIndex(model_name='configsnapshot', index=models.Index(
            fields=['device', '-collected_at'], name='l2top_cfg_device_date_idx')),
    ]
