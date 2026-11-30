from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [('netbox_l2_topology', '0009_execution'),
                    migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations = [
        migrations.CreateModel(name='OnboardingSession', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('addresses', models.JSONField(default=list)),
            ('created_at', models.DateTimeField(auto_now_add=True)),
            ('requested_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,
                related_name='+', to=settings.AUTH_USER_MODEL)),
        ], options={'ordering': ['-created_at', '-pk']}),
        migrations.CreateModel(name='OnboardingJob', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('operation', models.CharField(choices=[('discovery', 'Discovery')], max_length=24)),
            ('status', models.CharField(choices=[(s, s.title()) for s in ('pending', 'running', 'succeeded', 'failed')], default='pending', max_length=12)),
            ('claim_token', models.CharField(blank=True, default='', editable=False, max_length=36)),
            ('result', models.JSONField(default=dict, editable=False)),
            ('requested_at', models.DateTimeField(auto_now_add=True)),
            ('started_at', models.DateTimeField(blank=True, null=True)),
            ('finished_at', models.DateTimeField(blank=True, null=True)),
            ('session', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,
                related_name='jobs', to='netbox_l2_topology.onboardingsession')),
        ], options={'ordering': ['-requested_at', '-pk']}),
        migrations.AddConstraint(model_name='onboardingjob', constraint=models.UniqueConstraint(
            fields=['session'], condition=models.Q(status__in=['pending', 'running']),
            name='l2top_onboard_one_active')),
        migrations.AddIndex(model_name='onboardingjob', index=models.Index(
            fields=['status', 'requested_at'], name='l2top_onboard_queue_idx')),
    ]
