from netbox.plugins import PluginConfig


class L2TopologyConfig(PluginConfig):
    name = "netbox_l2_topology"
    verbose_name = "L2 Topology"
    description = "Logical topology, configuration snapshots, guarded VLAN execution and device onboarding"
    version = "0.13.1"
    min_version = "4.6.0"
    max_version = "4.6.99"
    base_url = "l2-topology"


config = L2TopologyConfig
