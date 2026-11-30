"""NetBox-supported template injection on a DCIM Device's detail page."""
from django.db.models import Q
from netbox.plugins import PluginTemplateExtension

from .models import LogicalLink
from . import config_views  # Register the core Device tab at plugin initialization.


class DeviceLogicalNeighbors(PluginTemplateExtension):
    models = ['dcim.device']

    def full_width_page(self):
        request = self.context['request']
        if not request.user.has_perm('netbox_l2_topology.view_logicallink'):
            return ''
        device = self.context['object']
        queryset = LogicalLink.objects.filter(
            Q(local_interface__device=device) | Q(remote_interface__device=device)
        ).select_related('local_interface__device', 'remote_interface__device',
                         'remote_endpoint').order_by('pk')
        rows = []
        for link in queryset:
            is_local = link.local_interface.device_id == device.pk
            own_port = link.local_interface.name if is_local else link.remote_interface.name
            if is_local:
                peer_name = (link.remote_interface.device.name if link.remote_interface_id
                             else link.remote_endpoint.label)
                peer_port = (link.remote_interface.name if link.remote_interface_id else link.remote_port)
                peer_device = link.remote_interface.device if link.remote_interface_id else None
            else:
                peer_name = link.local_interface.device.name
                peer_port = link.local_interface.name
                peer_device = link.local_interface.device
            rows.append({
                'link': link, 'own_port': own_port, 'peer_name': peer_name,
                'peer_port': peer_port, 'peer_url': peer_device.get_absolute_url() if peer_device else '',
                'direction': ('Parent' if link.parent_device_id == device.pk else 'Child' if link.parent_device_id else '—'),
            })
        return self.render('netbox_l2_topology/inc/device_neighbors.html', extra_context={
            'l2_neighbor_rows': rows, 'l2_device_id': device.pk,
        })


template_extensions = [DeviceLogicalNeighbors]
