from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0010_onboarding')]
    operations = [
        migrations.AddField(model_name='onboardingjob', name='parameters',
            field=models.JSONField(default=dict, editable=False)),
        migrations.AlterField(model_name='onboardingjob', name='operation',
            field=models.CharField(max_length=24, choices=[('discovery', 'Discovery'), ('import-preview', 'Import preview'), ('import-apply', 'Import apply'), ('bootstrap-test', 'SSH test'), ('bootstrap-apply', 'SSH bootstrap'), ('configs', 'Config collection'), ('lldp', 'LLDP collection & sync')])),
    ]
