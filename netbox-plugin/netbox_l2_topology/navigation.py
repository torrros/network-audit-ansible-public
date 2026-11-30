from netbox.plugins import PluginMenuItem

menu_items = (
    PluginMenuItem(
        link='plugins:netbox_l2_topology:dashboard',
        link_text='Network Audit Dashboard',
    ),
    PluginMenuItem(link='plugins:netbox_l2_topology:add-devices', link_text='Add Devices', permissions=['netbox_l2_topology.add_onboardingsession']),
    PluginMenuItem(link='plugins:netbox_l2_topology:map', link_text='L2 Topology Map'),
    PluginMenuItem(link='plugins:netbox_l2_topology:links', link_text='Logical L2 links'),
    PluginMenuItem(link='plugins:netbox_l2_topology:endpoints', link_text='Unresolved neighbors'),
    PluginMenuItem(link='plugins:netbox_l2_topology:configs', link_text='Actual configurations'),
    PluginMenuItem(link='plugins:netbox_l2_topology:config-overview', link_text='Configuration overview', permissions=['netbox_l2_topology.view_configsnapshot']),
    PluginMenuItem(link='plugins:netbox_l2_topology:change-plans', link_text='Change Plans', permissions=['netbox_l2_topology.view_changeplan']),
    PluginMenuItem(link='plugins:netbox_l2_topology:vlan-explorer', link_text='VLAN Explorer', permissions=['netbox_l2_topology.view_configsnapshot']),
)
