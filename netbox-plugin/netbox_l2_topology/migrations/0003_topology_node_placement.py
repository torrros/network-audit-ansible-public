import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_l2_topology', '0002_logicallink_parent_device'),
    ]

    operations = [
        migrations.CreateModel(
            name='TopologyNodePlacement',
            fields=[
                ('id', models.BigAutoField(
                    auto_created=True,
                    primary_key=True,
                    serialize=False,
                    verbose_name='ID',
                )),
                ('scope', models.CharField(
                    default='all',
                    max_length=64,
                )),
                ('x', models.PositiveIntegerField(default=0)),
                ('y', models.PositiveIntegerField(default=0)),
                ('pinned', models.BooleanField(default=False)),
                ('hidden', models.BooleanField(default=False)),
                ('last_updated', models.DateTimeField(auto_now=True)),
                ('device', models.ForeignKey(
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name='+',
                    to='dcim.device',
                )),
            ],
            options={
                'ordering': ['scope', 'device_id'],
                'constraints': [
                    models.UniqueConstraint(
                        fields=('device', 'scope'),
                        name='l2top_node_view_uniq',
                    ),
                ],
            },
        ),
    ]
