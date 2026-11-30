"""Read-only filtering of logical links by NetBox site."""


def filter_site_links(links, site_id, include_external=False):
    """
    Select links for one site.

    - Known internal link: both devices belong to the site.
    - Cross-site link: shown only when include_external=True.
    - Unresolved endpoint: attributed to its reporting device's site.
    - None site_id: return the full topology.
    """
    if site_id is None:
        return list(links)

    result = []

    for link in links:
        local_site_id = link.local_interface.device.site_id

        if link.remote_interface_id:
            remote_site_id = link.remote_interface.device.site_id

            internal = (
                local_site_id == site_id
                and remote_site_id == site_id
            )

            external = (
                include_external
                and site_id in (local_site_id, remote_site_id)
            )

            if internal or external:
                result.append(link)

        elif local_site_id == site_id:
            result.append(link)

    return result


def summarize_links(links, sites):
    """Read-only metrics based on stored logical L2 links."""
    from collections import Counter

    links = list(links)
    sites = list(sites)
    status_counts = Counter(link.status for link in links)

    device_ids = set()
    for link in links:
        device_ids.add(link.local_interface.device_id)
        if link.remote_interface_id is not None:
            device_ids.add(link.remote_interface.device_id)

    site_rows = []

    for site in sites:
        internal = 0
        external = 0
        unresolved = 0

        for link in links:
            local_site = link.local_interface.device.site_id

            if link.remote_interface_id is None:
                if local_site == site.pk:
                    unresolved += 1
                continue

            remote_site = link.remote_interface.device.site_id

            if local_site == site.pk and remote_site == site.pk:
                internal += 1
            elif local_site == site.pk or remote_site == site.pk:
                external += 1

        site_rows.append({
            "slug": site.slug,
            "name": site.name,
            "internal_links": internal,
            "external_links": external,
            "unresolved_links": unresolved,
        })

    mapped_sites = sum(
        1 for row in site_rows
        if (
            row["internal_links"] > 0
            or row["external_links"] > 0
            or row["unresolved_links"] > 0
        )
    )

    return {
        "total_links": len(links),
        "mapped_devices": len(device_ids),
        "verified_links": status_counts["verified"],
        "manual_links": status_counts["manual"],
        "candidate_links": status_counts["candidate"],
        "conflict_links": status_counts["conflict"],
        "stale_links": status_counts["stale"],
        "disabled_links": status_counts["disabled"],
        "attention_links": sum(
            status_counts[key]
            for key in ("candidate", "conflict", "stale")
        ),
        "unresolved_links": sum(
            link.remote_interface_id is None for link in links
        ),
        "mapped_sites": mapped_sites,
        "site_rows": site_rows,
    }
