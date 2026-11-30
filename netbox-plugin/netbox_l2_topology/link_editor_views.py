from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.http import JsonResponse
from django.urls import reverse_lazy
from django.views import View
from django.views.generic import CreateView, UpdateView
from dcim.models import Interface
from .models import LogicalLink
from .link_editor import DevicePortLinkForm

class LinkCreate(LoginRequiredMixin, PermissionRequiredMixin, CreateView):
    permission_required = 'netbox_l2_topology.add_logicallink'
    model = LogicalLink
    form_class = DevicePortLinkForm
    template_name = 'netbox_l2_topology/link_form_v04.html'
    success_url = reverse_lazy('plugins:netbox_l2_topology:links')

class LinkEdit(LoginRequiredMixin, PermissionRequiredMixin, UpdateView):
    permission_required = 'netbox_l2_topology.change_logicallink'
    model = LogicalLink
    form_class = DevicePortLinkForm
    template_name = 'netbox_l2_topology/link_form_v04.html'
    success_url = reverse_lazy('plugins:netbox_l2_topology:links')

    def get_form_class(self):
        if self.get_object().remote_endpoint_id:
            from .forms import LogicalLinkForm
            return LogicalLinkForm
        return self.form_class

    def get_template_names(self):
        if self.get_object().remote_endpoint_id:
            return ['netbox_l2_topology/link_form.html']
        return [self.template_name]

class DevicePorts(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'dcim.view_interface'
    def get(self, request):
        try:
            device_id = int(request.GET.get('device_id', ''))
        except (ValueError, TypeError):
            return JsonResponse({'error': 'device_id must be an integer'}, status=400)
        results = list(Interface.objects.filter(device_id=device_id).order_by('name').values('id', 'name'))
        return JsonResponse({'results': results})
