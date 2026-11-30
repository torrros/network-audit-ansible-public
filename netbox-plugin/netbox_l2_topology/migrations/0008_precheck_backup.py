from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_l2_topology', '0007_change_plan'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.CreateModel(
            name='PrecheckRun',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('status', models.CharField(max_length=12, choices=[('pending', 'Collecting / awaiting validation'), ('passed', 'Pre-check passed'), ('blocked', 'Blocked')], default='pending')),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('finished_at', models.DateTimeField(blank=True, null=True)),
                ('errors', models.JSONField(default=list)),
                ('warnings', models.JSONField(default=list)),
                ('plan', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='prechecks', to='netbox_l2_topology.changeplan')),
                ('requested_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={'ordering': ['-created_at', '-pk'], 'constraints': [
                models.UniqueConstraint(condition=models.Q(status='pending'), fields=('plan',), name='l2top_precheck_one_pending')]},
        ),
        migrations.CreateModel(
            name='ChangePlanBackup',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('expected_hash', models.CharField(max_length=64)),
                ('snapshot_id', models.PositiveBigIntegerField(blank=True, null=True)),
                ('source_hash', models.CharField(blank=True, default='', max_length=64)),
                ('collected_at', models.DateTimeField(blank=True, null=True)),
                ('parser_schema', models.PositiveSmallIntegerField(blank=True, null=True)),
                ('platform', models.CharField(blank=True, default='', max_length=48)),
                ('normalized', models.JSONField(default=dict, editable=False)),
                ('raw_config', models.TextField(blank=True, default='', editable=False)),
                ('captured_at', models.DateTimeField(blank=True, null=True)),
                ('error', models.CharField(blank=True, default='', max_length=100)),
                ('device', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to='dcim.device')),
                ('job', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, related_name='plan_backup', to='netbox_l2_topology.collectionrequest')),
                ('run', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='backups', to='netbox_l2_topology.precheckrun')),
            ],
            options={'ordering': ['device_id'], 'constraints': [
                models.UniqueConstraint(fields=('run', 'device'), name='l2top_precheck_device_uniq')]},
        ),
    ]
