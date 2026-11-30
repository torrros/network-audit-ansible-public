from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0011_onboarding_operations')]
    operations = [
        migrations.AddField(
            model_name='executionrun', name='rollback_of',
            field=models.ForeignKey(blank=True, editable=False, null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name='rollbacks', to='netbox_l2_topology.executionrun')),
        migrations.AddField(
            model_name='executionrun', name='post_state',
            field=models.JSONField(default=dict, editable=False)),
    ]
