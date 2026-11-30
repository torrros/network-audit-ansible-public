# Initial schema; review/check with manage.py makemigrations --check before production.
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [('dcim', '0001_initial')]
    operations = [
        migrations.CreateModel(
            name='DiscoveredEndpoint',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('identity_key', models.CharField(max_length=255, unique=True)),
                ('label', models.CharField(max_length=255)),
                ('management_ip', models.GenericIPAddressField(blank=True, null=True)),
                ('platform_hint', models.CharField(blank=True, max_length=64)),
                ('first_seen', models.DateTimeField()),
                ('last_seen', models.DateTimeField()),
                ('manual_lock', models.BooleanField(default=False)),
                ('notes', models.TextField(blank=True)),
                ('created', models.DateTimeField(auto_now_add=True)),
                ('last_updated', models.DateTimeField(auto_now=True)),
                ('resolved_device', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='dcim.device')),
            ],
            options={'ordering': ['label', 'pk']},
        ),
        migrations.CreateModel(
            name='ConfigSnapshot',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('source_hash', models.CharField(max_length=64)),
                ('collected_at', models.DateTimeField()),
                ('parser_schema', models.PositiveSmallIntegerField(default=1)),
                ('platform', models.CharField(default='aruba_aoss', max_length=48)),
                ('normalized', models.JSONField(default=dict)),
                ('created', models.DateTimeField(auto_now_add=True)),
                ('device', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to='dcim.device')),
            ],
            options={'ordering': ['-collected_at']},
        ),
        migrations.CreateModel(
            name='NeighborObservation',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('fingerprint', models.CharField(max_length=64, unique=True)),
                ('local_port', models.CharField(max_length=80)),
                ('remote_port', models.CharField(max_length=120)),
                ('protocol', models.CharField(default='lldp', max_length=12)),
                ('selection', models.CharField(default='candidate', max_length=24)),
                ('source_status', models.CharField(default='current', max_length=24)),
                ('collected_at', models.DateTimeField()),
                ('last_seen', models.DateTimeField()),
                ('context', models.JSONField(blank=True, default=dict)),
                ('created', models.DateTimeField(auto_now_add=True)),
                ('last_updated', models.DateTimeField(auto_now=True)),
                ('remote_device', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='dcim.device')),
                ('remote_endpoint', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='observations', to='netbox_l2_topology.discoveredendpoint')),
                ('source_device', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dcim.device')),
                ('source_interface', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='dcim.interface')),
            ],
            options={'ordering': ['source_device_id', 'local_port']},
        ),
        migrations.CreateModel(
            name='LogicalLink',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('link_key', models.CharField(max_length=64, unique=True)),
                ('remote_port', models.CharField(blank=True, max_length=120)),
                ('protocol', models.CharField(default='lldp', max_length=12)),
                ('status', models.CharField(choices=[('candidate', 'One-way candidate'), ('verified', 'Reciprocally observed'), ('manual', 'Manually approved'), ('stale', 'Not observed in recent complete scan'), ('conflict', 'Conflicting observations'), ('disabled', 'Excluded from path planning')], default='candidate', max_length=16)),
                ('manual_lock', models.BooleanField(default=False)),
                ('allow_automation', models.BooleanField(default=False)),
                ('last_seen', models.DateTimeField(blank=True, null=True)),
                ('notes', models.TextField(blank=True)),
                ('created', models.DateTimeField(auto_now_add=True)),
                ('last_updated', models.DateTimeField(auto_now=True)),
                ('local_interface', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to='dcim.interface')),
                ('remote_endpoint', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='logical_links', to='netbox_l2_topology.discoveredendpoint')),
                ('remote_interface', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='+', to='dcim.interface')),
            ],
            options={'ordering': ['local_interface_id', 'remote_port']},
        ),
        migrations.AddConstraint(
            model_name='configsnapshot',
            constraint=models.UniqueConstraint(fields=('device', 'source_hash'), name='l2top_config_uniq_sha'),
        ),
        migrations.AddIndex(
            model_name='neighborobservation',
            index=models.Index(fields=['source_device', 'source_status'], name='l2top_obs_status_idx'),
        ),
        migrations.AddIndex(
            model_name='logicallink',
            index=models.Index(fields=['status', 'manual_lock'], name='l2top_link_state_idx'),
        ),
    ]
