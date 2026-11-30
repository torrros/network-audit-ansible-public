"""Delete logical links from the map or links table."""

from urllib.parse import urlencode

from django.contrib.auth.decorators import login_required, permission_required
from django.db import transaction
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.decorators.http import require_POST
from dcim.models import Device

from .models import LogicalLink, TopologyHiddenLink


@require_POST
@login_required
@permission_required(
    "netbox_l2_topology.delete_logicallink",
    raise_exception=True,
)
def delete_link(request):
    try:
        link_id = int(request.POST.get("link_id", ""))
        if link_id <= 0:
            raise ValueError
    except (ValueError, TypeError):
        return HttpResponseBadRequest("Invalid link ID")

    with transaction.atomic():
        link = get_object_or_404(
            LogicalLink.objects.select_related(
                "local_interface__device",
                "remote_interface__device",
            ),
            pk=link_id,
        )

        device_ids = {link.local_interface.device_id}
        if link.remote_interface_id:
            device_ids.add(link.remote_interface.device_id)

        visible_ids = set(
            Device.objects.restrict(request.user, "view")
            .filter(pk__in=device_ids)
            .values_list("pk", flat=True)
        )

        if visible_ids != device_ids:
            return HttpResponseForbidden("Device access denied")

        link_key = link.link_key
        link.delete()

        # Remove obsolete visibility override, if one exists.
        TopologyHiddenLink.objects.filter(
            link_key=link_key
        ).delete()

    if request.POST.get("source") == "map":
        url = reverse("plugins:netbox_l2_topology:map")
        site = request.POST.get("site", "")
        if site:
            params = {"site": site}
            if request.POST.get("external") == "1":
                params["external"] = "1"
            url += "?" + urlencode(params)
        return redirect(url)

    return redirect("plugins:netbox_l2_topology:links")
