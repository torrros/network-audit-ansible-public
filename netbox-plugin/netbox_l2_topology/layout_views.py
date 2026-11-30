"""Save topology node positions without changing network devices."""

import json

from django.contrib.auth.decorators import (
    login_required,
    permission_required,
)
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_POST

from dcim.models import Device, Site

from .models import LogicalLink, TopologyNodePlacement, TopologyHiddenLink
from .site_filters import filter_site_links


@require_POST
@login_required
@permission_required(
    (
        "netbox_l2_topology.add_topologynodeplacement",
        "netbox_l2_topology.change_topologynodeplacement",
    ),
    raise_exception=True,
)
def save_layout(request):
    """Store positions only for devices available in this topology."""

    try:
        if len(request.body) > 100_000:
            raise ValueError("Request too large")

        data = json.loads(request.body)
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")

        site_slug = data.get("site", "")
        external = data.get("external", False)
        nodes = data.get("nodes")

        if not isinstance(site_slug, str):
            raise ValueError("Invalid site")
        if not isinstance(external, bool):
            raise ValueError("Invalid external filter")
        if not isinstance(nodes, list) or len(nodes) > 500:
            raise ValueError("Invalid nodes list")

        selected_site = (
            get_object_or_404(Site, slug=site_slug)
            if site_slug else None
        )
        scope = (
            f"site:{selected_site.pk}"
            if selected_site else "all"
        )

        positions = {}
        for item in nodes:
            if not isinstance(item, dict):
                raise ValueError("Invalid node")

            device_id = item.get("device_id")
            x = item.get("x")
            y = item.get("y")

            if any(
                type(value) is not int
                for value in (device_id, x, y)
            ):
                raise ValueError("Coordinates and ID must be integers")

            if (
                device_id <= 0
                or not 0 <= x <= 50_000
                or not 0 <= y <= 50_000
                or device_id in positions
            ):
                raise ValueError("Invalid or duplicate position")

            positions[device_id] = (x, y)

    except (ValueError, TypeError, KeyError) as exc:
        return JsonResponse(
            {"error": str(exc)},
            status=400,
        )

    links = list(
        LogicalLink.objects.select_related(
            "local_interface__device",
            "remote_interface__device",
        )
    )

    if selected_site:
        links = filter_site_links(
            links,
            selected_site.pk,
            include_external=external,
        )

    # Devices already represented by logical connections.
    allowed_ids = set()
    for link in links:
        allowed_ids.add(link.local_interface.device_id)
        if link.remote_interface_id is not None:
            allowed_ids.add(link.remote_interface.device_id)

    # Devices manually placed on this map are also valid.
    allowed_ids.update(
        TopologyNodePlacement.objects.filter(
            scope=scope,
            pinned=True,
            hidden=False,
        ).values_list("device_id", flat=True)
    )

    requested_ids = set(positions)

    # Respect NetBox visibility restrictions for Device objects.
    visible_ids = set(
        Device.objects.restrict(request.user, "view")
        .filter(pk__in=requested_ids)
        .values_list("pk", flat=True)
    )

    if not requested_ids.issubset(allowed_ids & visible_ids):
        return JsonResponse(
            {"error": "Device is not available in this view"},
            status=403,
        )

    with transaction.atomic():
        for device_id, (x, y) in positions.items():
            TopologyNodePlacement.objects.update_or_create(
                device_id=device_id,
                scope=scope,
                defaults={"x": x, "y": y},
            )

    return JsonResponse({
        "ok": True,
        "saved": len(positions),
    })


@require_POST
@login_required
@permission_required(
    (
        "netbox_l2_topology.add_topologynodeplacement",
        "netbox_l2_topology.change_topologynodeplacement",
    ),
    raise_exception=True,
)
def edit_device(request):
    """Add or hide an existing NetBox device on a topology map."""

    try:
        if len(request.body) > 4096:
            raise ValueError("Request too large")

        data = json.loads(request.body)

        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")

        action = data.get("action")
        device_id = data.get("device_id")
        site_slug = data.get("site", "")
        external = data.get("external", False)
        x = data.get("x", 200)
        y = data.get("y", 150)

        if action not in ("add", "remove"):
            raise ValueError("Invalid action")

        if type(device_id) is not int or device_id <= 0:
            raise ValueError("Invalid device ID")

        if not isinstance(site_slug, str):
            raise ValueError("Invalid site")

        if not isinstance(external, bool):
            raise ValueError("Invalid external filter")

        if (
            type(x) is not int
            or type(y) is not int
            or not 0 <= x <= 50000
            or not 0 <= y <= 50000
        ):
            raise ValueError("Invalid coordinates")

    except (ValueError, TypeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)

    site = (
        get_object_or_404(Site, slug=site_slug)
        if site_slug else None
    )

    scope = f"site:{site.pk}" if site else "all"

    device = get_object_or_404(
        Device.objects.restrict(request.user, "view"),
        pk=device_id,
    )

    if site and not external and device.site_id != site.pk:
        return JsonResponse(
            {"error": "Device is outside the selected site"},
            status=403,
        )

    TopologyNodePlacement.objects.update_or_create(
        device=device,
        scope=scope,
        defaults={
            "x": x,
            "y": y,
            "pinned": action == "add",
            "hidden": action == "remove",
        },
    )

    return JsonResponse({
        "ok": True,
        "action": action,
        "device_id": device.pk,
    })


@require_POST
@login_required
def toggle_link_visibility(request):
    """Hide or restore an L2 link without modifying LogicalLink."""

    try:
        if len(request.body) > 4096:
            raise ValueError("Request too large")

        data = json.loads(request.body)

        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")

        action = data.get("action")
        if action not in ("hide", "restore"):
            raise ValueError("Invalid action")

        identifier = data.get(
            "link_id" if action == "hide" else "hidden_id"
        )
        if type(identifier) is not int or identifier <= 0:
            raise ValueError("Invalid ID")

    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)

    permission = (
        "netbox_l2_topology.add_topologyhiddenlink"
        if action == "hide"
        else "netbox_l2_topology.delete_topologyhiddenlink"
    )

    if (
        not request.user.has_perm(
            "netbox_l2_topology.view_logicallink"
        )
        or not request.user.has_perm(permission)
    ):
        return JsonResponse({"error": "Permission denied"}, status=403)

    if action == "hide":
        link = get_object_or_404(
            LogicalLink.objects.select_related(
                "local_interface__device",
                "remote_interface__device",
            ),
            pk=identifier,
        )
    else:
        hidden = get_object_or_404(
            TopologyHiddenLink,
            pk=identifier,
        )
        link = LogicalLink.objects.select_related(
            "local_interface__device",
            "remote_interface__device",
        ).filter(link_key=hidden.link_key).first()

    if link is not None:
        ids = {link.local_interface.device_id}
        if link.remote_interface_id:
            ids.add(link.remote_interface.device_id)

        visible = set(
            Device.objects.restrict(request.user, "view")
            .filter(pk__in=ids)
            .values_list("pk", flat=True)
        )

        if ids != visible:
            return JsonResponse(
                {"error": "Device permission denied"},
                status=403,
            )

    if action == "hide":
        TopologyHiddenLink.objects.get_or_create(
            link_key=link.link_key
        )
    else:
        hidden.delete()

    return JsonResponse({"ok": True, "action": action})
