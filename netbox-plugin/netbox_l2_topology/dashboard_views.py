"""Read-only network audit dashboard."""

from django.contrib.auth.mixins import (
    LoginRequiredMixin,
    PermissionRequiredMixin,
)
from django.db.models import Count, Max, Q
from django.views.generic import TemplateView

from dcim.models import Device, Site, Interface

from .models import (
    ConfigSnapshot,
    LogicalLink,
    NeighborObservation,
)
from .site_filters import summarize_links
from .vendor_stats import build_vendor_coverage
from .network_views import latest_snapshots
from .network_display import configuration_coverage, audit_distribution
from .platform_registry import model_platform, platform_label, capable


class AuditDashboard(
    LoginRequiredMixin,
    PermissionRequiredMixin,
    TemplateView,
):
    permission_required = "netbox_l2_topology.view_logicallink"
    template_name = "netbox_l2_topology/dashboard.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)

        user = self.request.user
        inventory = Device.objects.restrict(user, "view")
        visible = inventory.values('pk')
        interfaces = Interface.objects.restrict(user, 'view').values('pk')
        link_qs = (LogicalLink.objects.filter(local_interface__device_id__in=visible,
                                              local_interface_id__in=interfaces)
                   .filter(Q(remote_interface__isnull=True) |
                           Q(remote_interface__device_id__in=visible, remote_interface_id__in=interfaces)))
        if not user.has_perm('netbox_l2_topology.view_discoveredendpoint'):
            link_qs = link_qs.filter(remote_endpoint__isnull=True)
        links = list(
            link_qs.select_related(
                "local_interface__device",
                "remote_interface__device",
                "remote_endpoint",
            ).order_by("pk")
        )
        sites = list(Site.objects.order_by("name"))

        stats = summarize_links(links, sites)
        context.update(stats)

        # Inventory visible to this NetBox user (same scope as links).
        mapped_ids = {
            link.local_interface.device_id
            for link in links
        }
        mapped_ids.update(
            link.remote_interface.device_id
            for link in links
            if link.remote_interface_id is not None
        )

        manufacturer = "device_type__manufacturer__name"

        inventory_rows = list(
            inventory.values(manufacturer)
            .annotate(total=Count("pk"))
        )

        mapped_rows = list(
            inventory.filter(pk__in=mapped_ids)
            .values(manufacturer)
            .annotate(total=Count("pk"))
        )

        context.update(
            build_vendor_coverage(inventory_rows, mapped_rows)
        )

        can_view_config = user.has_perm(
            "netbox_l2_topology.view_configsnapshot"
        )
        can_view_observations = user.has_perm(
            "netbox_l2_topology.view_neighborobservation"
        )

        context["can_view_config"] = can_view_config
        context["can_view_observations"] = can_view_observations

        if can_view_config:
            config_stats = ConfigSnapshot.objects.filter(device__in=inventory).aggregate(
                total=Count("pk"),
                latest=Max("collected_at"),
            )
            context["config_snapshot_count"] = config_stats["total"]
            context["latest_config_snapshot"] = config_stats["latest"]
            docs = {s.device_id: s.normalized for s in latest_snapshots(user)}
            scope = [(d.pk, platform_label(model_platform(d)), capable(d, 'collect_config'))
                     for d in inventory.select_related('device_type__manufacturer', 'platform')]
            context['config_platform_rows'], context['config_coverage'] = configuration_coverage(scope, docs)
            context['audit_rows'] = audit_distribution(docs.values())

        if can_view_observations:
            observations = NeighborObservation.objects.filter(source_device__in=inventory).filter(
                Q(remote_device__isnull=True) | Q(remote_device__in=inventory))
            if not user.has_perm('netbox_l2_topology.view_discoveredendpoint'):
                observations = observations.filter(remote_endpoint__isnull=True)
            lldp_stats = observations.aggregate(
                total=Count("pk"),
                latest=Max("collected_at"),
            )
            context["observation_count"] = lldp_stats["total"]
            context["latest_lldp_observation"] = lldp_stats["latest"]

        return context
