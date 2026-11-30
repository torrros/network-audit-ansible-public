from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0008_precheck_backup'),
                    migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations = [
        migrations.CreateModel(name='ExecutionRun', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('status', models.CharField(choices=[(v, v.title()) for v in ('queued', 'preflight', 'applying', 'verifying', 'saving', 'syncing', 'checked', 'succeeded', 'blocked', 'partial')], default='queued', max_length=12)),
            ('mode', models.CharField(blank=True, default='', max_length=8)),
            ('claim_token', models.CharField(blank=True, default='', editable=False, max_length=36)),
            ('created_at', models.DateTimeField(auto_now_add=True)),
            ('started_at', models.DateTimeField(blank=True, null=True)),
            ('finished_at', models.DateTimeField(blank=True, null=True)),
            ('events', models.JSONField(default=list)),
            ('write_started', models.BooleanField(default=False)),
            ('plan', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='executions', to='netbox_l2_topology.changeplan')),
            ('precheck', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, related_name='execution', to='netbox_l2_topology.precheckrun')),
            ('requested_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to=settings.AUTH_USER_MODEL)),
        ], options={'ordering': ['-created_at', '-pk'], 'permissions': [('execute_changeplan', 'Can execute approved change plans')]}),
        migrations.CreateModel(name='ExecutionLock', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('device', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, related_name='+', to='dcim.device')),
            ('run', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='locks', to='netbox_l2_topology.executionrun')),
        ]),
    ]
