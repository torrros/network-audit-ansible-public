from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_l2_topology', '0003_topology_node_placement'),
    ]

    operations = [
        migrations.CreateModel(
            name='TopologyHiddenLink',
            fields=[
                ('id', models.BigAutoField(
                    auto_created=True,
                    primary_key=True,
                    serialize=False,
                    verbose_name='ID',
                )),
                ('link_key', models.CharField(
                    max_length=64,
                    unique=True,
                )),
                ('created', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ['link_key'],
            },
        ),
    ]
