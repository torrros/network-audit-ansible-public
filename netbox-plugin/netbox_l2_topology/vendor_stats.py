"""Read-only vendor coverage calculations."""


def build_vendor_coverage(inventory_rows, mapped_rows):
    """Compare NetBox inventory with devices represented in L2 links."""

    inventory = {}
    mapped = {}

    for row in inventory_rows:
        name = row["device_type__manufacturer__name"] or "Unknown"
        inventory[name] = inventory.get(name, 0) + row["total"]

    for row in mapped_rows:
        name = row["device_type__manufacturer__name"] or "Unknown"
        mapped[name] = mapped.get(name, 0) + row["total"]

    for name, count in mapped.items():
        if count > inventory.get(name, 0):
            raise ValueError(
                "Mapped devices exceed inventory for vendor: " + name
            )

    vendor_rows = []

    for name, total in sorted(
        inventory.items(),
        key=lambda item: (-item[1], item[0].casefold()),
    ):
        covered = mapped.get(name, 0)

        vendor_rows.append({
            "name": name,
            "total": total,
            "mapped": covered,
            "not_mapped": total - covered,
            "coverage_percent": round(
                100 * covered / total, 1
            ) if total else 0.0,
        })

    inventory_count = sum(inventory.values())
    mapped_count = sum(mapped.values())

    return {
        "inventory_count": inventory_count,
        "inventory_mapped_count": mapped_count,
        "inventory_unmapped_count": inventory_count - mapped_count,
        "inventory_coverage_percent": round(
            100 * mapped_count / inventory_count, 1
        ) if inventory_count else 0.0,
        "vendor_rows": vendor_rows,
    }
