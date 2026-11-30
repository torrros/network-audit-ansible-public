from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.urls import reverse_lazy
from django.views.generic import CreateView, ListView, UpdateView
from .forms import LogicalLinkForm
from .models import ConfigSnapshot, DiscoveredEndpoint, LogicalLink
from dcim.models import Device


class LinkList(LoginRequiredMixin, PermissionRequiredMixin, ListView):
    permission_required = 'netbox_l2_topology.view_logicallink'
    model = LogicalLink
    context_object_name = 'links'
    paginate_by = 100
    template_name = 'netbox_l2_topology/links.html'

    def get_queryset(self):
        return super().get_queryset().select_related('local_interface__device',
                'remote_interface__device', 'remote_endpoint')


class LinkCreate(LoginRequiredMixin, PermissionRequiredMixin, CreateView):
    permission_required = 'netbox_l2_topology.add_logicallink'
    model = LogicalLink
    form_class = LogicalLinkForm
    template_name = 'netbox_l2_topology/link_form.html'
    success_url = reverse_lazy('plugins:netbox_l2_topology:links')


class LinkEdit(LoginRequiredMixin, PermissionRequiredMixin, UpdateView):
    permission_required = 'netbox_l2_topology.change_logicallink'
    model = LogicalLink
    form_class = LogicalLinkForm
    template_name = 'netbox_l2_topology/link_form.html'
    success_url = reverse_lazy('plugins:netbox_l2_topology:links')


class EndpointList(LoginRequiredMixin, PermissionRequiredMixin, ListView):
    permission_required = 'netbox_l2_topology.view_discoveredendpoint'
    model = DiscoveredEndpoint
    context_object_name = 'endpoints'
    paginate_by = 100
    template_name = 'netbox_l2_topology/endpoints.html'


class ConfigList(LoginRequiredMixin, PermissionRequiredMixin, ListView):
    permission_required = 'netbox_l2_topology.view_configsnapshot'
    model = ConfigSnapshot
    context_object_name = 'snapshots'
    paginate_by = 100
    template_name = 'netbox_l2_topology/configs.html'

    def get_queryset(self):
        return (super().get_queryset().filter(device__in=Device.objects.restrict(self.request.user, 'view'))
                .select_related('device').defer('raw_config'))
