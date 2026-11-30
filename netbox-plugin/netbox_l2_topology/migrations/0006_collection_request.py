from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0005_config_storage')]
    operations = [
        migrations.CreateModel(name='CollectionRequest', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('requested_by', models.CharField(max_length=150)),
            ('status', models.CharField(choices=[('pending', 'Queued'), ('running', 'Running'),
                ('succeeded', 'Succeeded'), ('failed', 'Failed')], default='pending', max_length=12)),
            ('claim_token', models.CharField(blank=True, default='', editable=False, max_length=36)),
            ('requested_at', models.DateTimeField(auto_now_add=True)),
            ('started_at', models.DateTimeField(blank=True, null=True)),
            ('finished_at', models.DateTimeField(blank=True, null=True)),
            ('result', models.CharField(blank=True, default='', max_length=80)),
            ('device', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to='dcim.device')),
        ], options={'ordering': ['-requested_at', '-pk']}),
        migrations.AddConstraint(model_name='collectionrequest', constraint=models.UniqueConstraint(
            fields=['device'], condition=models.Q(status__in=['pending', 'running']), name='l2top_collect_one_active')),
        migrations.AddIndex(model_name='collectionrequest', index=models.Index(
            fields=['status', 'requested_at'], name='l2top_collect_queue_idx')),
    ]
