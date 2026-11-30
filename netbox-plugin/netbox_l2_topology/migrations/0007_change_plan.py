from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_l2_topology', '0006_collection_request'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.CreateModel(
            name='ChangePlan',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('preview_id', models.UUIDField(unique=True, editable=False)),
                ('vlan', models.PositiveSmallIntegerField()),
                ('status', models.CharField(max_length=12, choices=[('draft', 'Draft'), ('approved', 'Approved'), ('cancelled', 'Cancelled')], default='draft')),
                ('payload', models.JSONField(editable=False)),
                ('digest', models.CharField(max_length=64, editable=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('approved_at', models.DateTimeField(null=True, blank=True)),
                ('cancelled_at', models.DateTimeField(null=True, blank=True)),
                ('created_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('approved_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', null=True, blank=True, to=settings.AUTH_USER_MODEL)),
                ('cancelled_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='+', null=True, blank=True, to=settings.AUTH_USER_MODEL)),
            ],
            options={'ordering': ['-created_at', '-pk'], 'permissions': [('approve_changeplan', 'Can approve change plans')],
                     'indexes': [models.Index(fields=['status', '-created_at'], name='l2top_plan_status_date_idx')]},
        ),
    ]
