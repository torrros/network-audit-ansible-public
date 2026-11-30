"""Conservative stale detection for confirmed complete LLDP scans."""

from datetime import datetime, timedelta, timezone


def object_id(value):
    return value.get("id") if isinstance(value, dict) else value


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None
    return result.astimezone(timezone.utc) if result.tzinfo else None


def mark_stale(api, docs, by_key, observed_pairs, max_age_hours=24):
    """Only stale automatic links absent from complete, fresh scans."""

    now = datetime.now(timezone.utc)
    coverage = {}
    devices = {}

    for doc in docs:
        if doc.get("scan_complete") is not True:
            continue

        name = doc.get("identity", {}).get("inventory_name")
        when = timestamp(doc.get("collected_utc"))

        if not name or when is None:
            continue

        age = now - when
        if not timedelta(0) <= age <= timedelta(hours=max_age_hours):
            continue

        observations = doc.get("observations")
        if not isinstance(observations, list):
            raise ValueError("Invalid complete LLDP observations")

        if name in devices:
            raise ValueError("Duplicate complete LLDP source: " + name)

        device = api.one("dcim/devices/", {"name": name})
        if not device or device.get("name") != name:
            raise ValueError("Unknown LLDP source device: " + name)

        device_id = device["id"]
        if device_id in coverage:
            raise ValueError("Duplicate LLDP source device ID")

        devices[name] = device_id
        ports = {
            str(row["local_port"])
            for row in observations
            if isinstance(row, dict) and row.get("local_port") is not None
        }

        coverage[device_id] = (when, ports)

    print("Complete fresh LLDP sources:", len(coverage))

    iface_cache = {}

    def interface_info(interface_id):
        if interface_id not in iface_cache:
            data = api.req(f"dcim/interfaces/{interface_id}/")

            if not isinstance(data, dict) or data.get("id") != interface_id:
                raise ValueError("Unexpected interface API response")

            device_id = object_id(data.get("device"))
            name = data.get("name")

            if not isinstance(device_id, int) or not isinstance(name, str):
                raise ValueError("Incomplete interface data")

            iface_cache[interface_id] = device_id, name

        return iface_cache[interface_id]

    marked = 0
    processed = set()

    for link in list(by_key.values()):
        link_id = link["id"]

        if link_id in processed:
            continue
        processed.add(link_id)

        if (
            link.get("protocol") != "lldp"
            or link.get("manual_lock")
            or link.get("status") not in ("verified", "candidate")
        ):
            continue

        a = object_id(link.get("local_interface"))
        b = object_id(link.get("remote_interface"))

        # Do not stale unresolved neighbors.
        if not a or not b:
            continue

        pair = tuple(sorted((a, b)))

        if pair in observed_pairs:
            continue

        device_a, port_a = interface_info(a)
        device_b, port_b = interface_info(b)

        if device_a == device_b:
            continue

        if device_a not in coverage or device_b not in coverage:
            continue

        time_a, observed_a = coverage[device_a]
        time_b, observed_b = coverage[device_b]

        # Require approximately the same collection cycle.
        if abs(time_a - time_b) > timedelta(hours=2):
            continue

        # Another observed neighbor on either port means review,
        # not proof that the old link has disappeared.
        if port_a in observed_a or port_b in observed_b:
            print(" REVIEW changed/uncertain neighbor:", link["link_key"])
            continue

        last_seen = link.get("last_seen")
        last_seen_at = timestamp(last_seen)

        if last_seen and last_seen_at is None:
            continue
        if last_seen_at and last_seen_at > max(time_a, time_b):
            continue

        print(" STALE:", link["link_key"])

        api.upsert(
            "plugins/l2-topology/links/",
            {"link_key": link["link_key"]},
            {"status": "stale"},
            lock=True,
        )

        marked += 1

    api.counts["stale"] = marked
    print("Stale candidates:", marked)
