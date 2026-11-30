"""Create manual links, optionally adding missing NetBox interfaces."""

import json

from django.contrib.auth.decorators import login_required, permission_required
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.views.decorators.http import require_POST
from dcim.models import Device, Interface

from .link_editor import DevicePortLinkForm
from .models import TopologyHiddenLink


class MapLinkError(Exception):
    pass


@require_POST
@login_required
@permission_required("netbox_l2_topology.add_logicallink", raise_exception=True)
def create_map_link(request):
    try:
        if len(request.body) > 8192:
            raise MapLinkError("Request too large")

        data = json.loads(request.body)
        if not isinstance(data, dict):
            raise MapLinkError("Invalid request")

        for key in ("device_a", "device_b"):
            if type(data.get(key)) is not int or data[key] <= 0:
                raise MapLinkError(f"Invalid {key}")

        if data["device_a"] == data["device_b"]:
            raise MapLinkError("Choose two different devices")

        parent = data.get("parent_side", "")
        notes = data.get("notes", "")

        if parent not in ("", "a", "b"):
            raise MapLinkError("Invalid parent direction")

        if not isinstance(notes, str) or len(notes) > 2000:
            raise MapLinkError("Invalid notes")

        new_names = {}

        for side in ("a", "b"):
            name = data.get(f"new_port_{side}", "")

            if not isinstance(name, str):
                raise MapLinkError("Invalid interface name")

            name = name.strip()

            if len(name) > 64 or any(ord(c) < 32 for c in name):
                raise MapLinkError("Invalid interface name")

            new_names[side] = name

            if not name:
                port_id = data.get(f"port_{side}")
                if type(port_id) is not int or port_id <= 0:
                    raise MapLinkError(
                        f"Select Interface {side.upper()} "
                        "or enter a new interface name"
                    )

    except (MapLinkError, ValueError, TypeError, UnicodeDecodeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)

    device_ids = {data["device_a"], data["device_b"]}

    devices = {
        device.pk: device
        for device in Device.objects.restrict(request.user, "view")
        .filter(pk__in=device_ids)
    }

    if set(devices) != device_ids:
        return JsonResponse(
            {"error": "Device not available"},
            status=403,
        )

    if not request.user.has_perm("dcim.view_interface"):
        return JsonResponse(
            {"error": "Interface view permission required"},
            status=403,
        )

    if any(new_names.values()) and not request.user.has_perm(
        "dcim.add_interface"
    ):
        return JsonResponse(
            {"error": "Interface creation permission required"},
            status=403,
        )

    try:
        with transaction.atomic():
            ports = {}

            for side in ("a", "b"):
                device = devices[data[f"device_{side}"]]
                name = new_names[side]

                if name:
                    interface = Interface.objects.filter(
                        device=device,
                        name=name,
                    ).first()

                    if interface is None:
                        interface = Interface(
                            device=device,
                            name=name,
                            type="other",
                        )
                        interface.full_clean()
                        interface.save()

                else:
                    interface = Interface.objects.filter(
                        pk=data[f"port_{side}"],
                        device=device,
                    ).first()

                    if interface is None:
                        raise MapLinkError(
                            f"Invalid Interface {side.upper()}"
                        )

                ports[side] = interface

            form = DevicePortLinkForm(data={
                "device_a": data["device_a"],
                "port_a": ports["a"].pk,
                "device_b": data["device_b"],
                "port_b": ports["b"].pk,
                "parent_side": parent,
                "status": "manual",
                "manual_lock": "on",
                "allow_automation": "",
                "notes": notes,
            })

            if not form.is_valid():
                errors = "; ".join(
                    f"{field}: {', '.join(messages)}"
                    for field, messages in form.errors.items()
                )
                raise MapLinkError(errors)

            link = form.save()

            TopologyHiddenLink.objects.filter(
                link_key=link.link_key
            ).delete()

    except MapLinkError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except ValidationError as exc:
        return JsonResponse(
            {"error": "; ".join(exc.messages)},
            status=400,
        )
    except IntegrityError:
        return JsonResponse(
            {"error": "Interface or logical link already exists"},
            status=409,
        )

    return JsonResponse({
        "ok": True,
        "id": link.pk,
        "status": link.status,
        "url": link.get_absolute_url(),
    })
