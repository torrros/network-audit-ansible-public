"""Conservative ArubaOS-Switch LLDP/CDP neighbor parser.

Observed neighbors are retained separately from topology candidates.  Does not
invent NetBox cables or treat VLAN tagging as proof of a switch-to-switch link.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

# Explicitly requested exclusions. Keep every excluded item in observations.
DEFAULT_IGNORE_NAMES = [r"^DESKTOP-", r"^TRR_"]
NETWORK_HINT = re.compile(
    r"(?i)(?:cisco\s+ios|c3750|catalyst|arubaos.?switch|hpe\s+.*switch|"
    r"procurve|aruba\s+.*switch|d-link|des[- ]?3200|aos-cx)"
)
FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z ]*?)\s*:\s*(.*?)\s*$")
PORT_LINE = re.compile(r"^\s*(\S+)\s*\|\s*")


def canonical_port(port: str | None) -> str | None:
    """Port IDs are vendor-specific; normalize common Cisco long/short forms only."""
    if not port:
        return None
    p = re.sub(r"\s+", "", port).lower()
    for prefix, names in (
        ("gi", ["gigabitethernet", "gi"]),
        ("te", ["tengigabitethernet", "te"]),
        ("fa", ["fastethernet", "fa"]),
        ("eth", ["ethernet", "eth"]),
    ):
        for name in names:
            if p.startswith(name):
                suffix = p[len(name):]
                if re.fullmatch(r"\d+(?:/\d+)+", suffix):
                    return prefix + suffix
    return p


def cisco_physical_port(value):
    """Accept a complete Cisco Ethernet interface name, never free text."""
    if not isinstance(value, str) or not re.fullmatch(
            r'(?:gi|gigabitethernet|te|tengigabitethernet|fa|fastethernet|eth|ethernet)\d+(?:/\d+)+',
            value.strip(), re.I):
        return None
    return canonical_port(value)


def parse_summary(text: str) -> list[dict[str, Any]]:
    """Parse a fixed-width display, preserving truncated fields as uncertain."""
    lines = text.replace("\r", "").splitlines()
    header = next((line for line in lines if "LocalPort" in line and "ChassisId" in line
                   and "PortId" in line and "SysName" in line), None)
    if header is None:
        return []
    start = {key: header.index(key) for key in ("ChassisId", "PortId", "PortDescr", "SysName")}
    entries: list[dict[str, Any]] = []
    for line in lines:
        m = PORT_LINE.match(line)
        if not m or not m.group(1).isdigit():
            continue
        local = m.group(1)
        def extract(a: str, b: str | None = None) -> str:
            return line[start[a]:start[b] if b else None].strip() if len(line) > start[a] else ""
        row = {
            "local_port": local,
            "chassis_id": extract("ChassisId", "PortId"),
            "remote_port_id": extract("PortId", "PortDescr"),
            "port_description": extract("PortDescr", "SysName"),
            "sys_name": extract("SysName"),
        }
        entries.append(row)
    return entries


def parse_details(text: str) -> list[dict[str, Any]]:
    """Each port detail can contain several advertisements (LLDP + CDP)."""
    blocks = re.split(r"(?=^\s*Local Port\s*:\s*)", text.replace("\r", ""), flags=re.M)
    entries = []
    for block in blocks:
        fields: dict[str, str] = {}
        for line in block.splitlines():
            m = FIELD.match(line)
            if m:
                fields[m.group(1).strip().lower()] = m.group(2).strip()
        if "local port" not in fields:
            continue
        addresses = []
        for m in re.finditer(
            r"Remote Management Address\s*\n\s*Type\s*:\s*(\S+)\s*\n\s*Address\s*:\s*([^\n]+)",
            block, flags=re.I,
        ):
            addr_type, addr = m.group(1).lower(), m.group(2).strip()
            addresses.append({"type": addr_type, "address": addr})
        management_ips = []
        for a in addresses:
            if a["type"] != "ipv4":
                continue
            try:
                management_ips.append(str(ipaddress.IPv4Address(a["address"])))
            except ipaddress.AddressValueError:
                pass
        def capabilities(key: str) -> list[str]:
            return [p.strip().lower() for p in fields.get(key, "").split(",") if p.strip()]
        pvid = fields.get("pvid", "")
        entries.append({
            "local_port": fields["local port"],
            "chassis_type": fields.get("chassistype") or None,
            "chassis_id": fields.get("chassisid") or None,
            "port_type": fields.get("porttype") or None,
            "remote_port_id": fields.get("portid") or None,
            "port_description": fields.get("portdescr") or None,
            "sys_name": fields.get("sysname") or None,
            "system_description": fields.get("system descr") or None,
            "pvid": int(pvid) if pvid.isdigit() else None,
            "capabilities_supported": capabilities("system capabilities supported"),
            "capabilities_enabled": capabilities("system capabilities enabled"),
            "management_addresses": addresses,
            "management_ips": management_ips,
            "source": "detail",
        })
    return entries


def parse_bulk_details(summary, bulk):
    """Require complete, mutually consistent AOS-S summary and bulk evidence."""
    from collections import Counter
    if (not isinstance(summary, str) or not isinstance(bulk, str)
            or not all(k in summary for k in ("LocalPort", "ChassisId", "PortId", "SysName"))
            or "LLDP Remote Device Information Detail" not in bulk
            or any(re.search(r"(?mi)^\s*(?:Invalid input|Incomplete command|Ambiguous command|-- MORE --)", text)
                   for text in (summary, bulk))):
        raise ValueError("Incomplete AOS-S bulk LLDP capture")
    rows, detailed = parse_summary(summary), parse_details(bulk)
    if (len(rows) != len(re.findall(r'(?m)^\s*\d+\s*\|', summary))
            or len(detailed) != len(re.findall(r'(?m)^\s*Local Port\s*:', bulk))):
        raise ValueError("Unparsed AOS-S LLDP rows")
    def identity(items):
        return Counter((str(e["local_port"]), re.sub(r"[\s:-]", "", e.get("chassis_id") or "").lower(),
                        canonical_port(e.get("remote_port_id"))) for e in items)
    if (any(not e.get("chassis_id") or not e.get("remote_port_id")
            or "..." in e["chassis_id"] or "..." in e["remote_port_id"] for e in rows + detailed)
            or identity(rows) != identity(detailed)
            or any(n > 1 for n in identity(detailed).values())):
        raise ValueError("AOS-S bulk LLDP summary/detail mismatch")
    return rows, detailed


def parse_lldp_snapshot(source: dict[str, Any], *, known_devices: list[dict[str, str]] | None = None,
                        ignore_name_patterns: list[str] | None = None,
                        local_interfaces: dict[str, Any] | None = None,
                        local_config_collected_utc: str | None = None) -> dict[str, Any]:
    """Normalized observations, candidates, excluded, and unresolved in one JSON.

    known_devices: [{'name': 'example-switch', 'management_ip': '192.0.2.10'}, ...]
    known device identity is advisory, not a NetBox configuration update.
    """
    platform = source.get("platform", "aruba_aoss")
    if platform == "aruba_aoscx":
        from .aoscx_lldp import capture_rows
        rows, detailed = capture_rows(source)
        return normalize_observations(source, rows, detailed, True,
                                      known_devices=known_devices,
                                      ignore_name_patterns=ignore_name_patterns,
                                      local_interfaces=local_interfaces,
                                      local_config_collected_utc=local_config_collected_utc)
    if platform != "aruba_aoss":
        raise ValueError("Unsupported LLDP platform")
    cmds = source.get("commands", {})
    summary = cmds.get("show lldp info remote-device", "")
    details = cmds.get("details", {})
    if not isinstance(summary, str) or not isinstance(details, dict):
        raise ValueError("Malformed LLDP raw snapshot commands")
    rows = parse_summary(summary)
    if "bulk_detail" in cmds:
        if source.get("scan_complete") is not True:
            raise ValueError("Incomplete AOS-S bulk LLDP capture")
        rows, detailed = parse_bulk_details(summary, cmds["bulk_detail"])
        return normalize_observations(source, rows, detailed, True,
                                      known_devices=known_devices, ignore_name_patterns=ignore_name_patterns,
                                      local_interfaces=local_interfaces,
                                      local_config_collected_utc=local_config_collected_utc)

    # A full scan requires a valid summary and details for every
    # local port in that summary.
    summary_ok = all(
        field in summary
        for field in ("LocalPort", "ChassisId", "PortId", "SysName")
    )
    expected_ports = {str(row["local_port"]) for row in rows}
    details_ok = set(map(str, details)) == expected_ports

    for port, body in details.items():
        if not isinstance(body, str):
            details_ok = False
            break
        parsed = parse_details(body)
        if not parsed or any(
            item["local_port"] != str(port) for item in parsed
        ):
            details_ok = False
            break

    scan_complete = (
        source.get("scan_complete") is True
        and summary_ok
        and details_ok
    )
    detailed: list[dict[str, Any]] = []
    for local_port, body in details.items():
        if not isinstance(body, str):
            continue
        parsed = parse_details(body)
        for e in parsed:
            if e["local_port"] != str(local_port):
                raise ValueError(f"Port detail mismatch: requested {local_port}, got {e['local_port']}")
        detailed += parsed
    # Keep the summary rows only when there is no detail for that port.
    detailed_ports = {item["local_port"] for item in detailed}
    observations: list[dict[str, Any]] = detailed + [
        {
            **row, "chassis_type": None, "port_type": None,
            "system_description": None, "pvid": None,
            "capabilities_supported": [], "capabilities_enabled": [],
            "management_addresses": [], "management_ips": [], "source": "summary_only",
        }
        for row in rows if row["local_port"] not in detailed_ports
    ]

    return normalize_observations(source, rows, detailed, scan_complete,
                                  observations=observations, known_devices=known_devices,
                                  ignore_name_patterns=ignore_name_patterns,
                                  local_interfaces=local_interfaces,
                                  local_config_collected_utc=local_config_collected_utc)


def normalize_observations(source, rows, detailed, scan_complete, *, observations=None,
                           known_devices=None, ignore_name_patterns=None,
                           local_interfaces=None, local_config_collected_utc=None):
    """Shared selection, identity resolution and normalized LLDP contract."""
    if observations is None:
        observations = detailed
    by_ip: dict[str, set[str]] = {}
    by_name: dict[str, set[str]] = {}
    for known in known_devices or []:
        name, address = known.get("name"), known.get("management_ip")
        if not name:
            continue
        by_name.setdefault(name.lower(), set()).add(name)
        if address:
            by_ip.setdefault(address, set()).add(name)
    regexes = [re.compile(p, flags=re.I) for p in (
        DEFAULT_IGNORE_NAMES if ignore_name_patterns is None else ignore_name_patterns
    )]
    for i, entry in enumerate(observations):
        entry["id"] = f"obs-{i+1:03d}"
        cfg = (local_interfaces or {}).get(str(entry["local_port"]))
        entry["local_interface_config"] = ({
            "tagged_vlans": cfg.get("tagged_vlans", []),
            "untagged_vlan": cfg.get("untagged_vlan"),
            "config_collected_utc": local_config_collected_utc,
        } if cfg is not None and cfg.get("membership_known") is not False else None)
        entry["remote_port_canonical"] = canonical_port(entry.get("remote_port_id"))
        # Cisco can advertise a description as Port-ID, with the actual
        # physical interface name in Port-Desc. Preserve both raw fields.
        cisco_evidence = bool(re.search(r"(?i)\bcisco\s+ios\b|\bcatalyst\b",
                                        entry.get("system_description") or ""))
        port_issue = False
        if cisco_evidence:
            port_id = cisco_physical_port(entry.get("remote_port_id"))
            port_desc = cisco_physical_port(entry.get("port_description"))
            port_issue = (not (port_id or port_desc)
                          or bool(port_id and port_desc and port_id != port_desc))
            entry["remote_port_canonical"] = None if port_issue else (port_id or port_desc)
            entry["remote_port_source"] = ("review" if port_issue else
                                            "port_id" if port_id else "port_description")
        entry["resolved_device"] = None
        entry["resolution"] = "unresolved"
        entry["selection"] = "review"
        entry["reason"] = "insufficient_evidence"
        name = (entry.get("sys_name") or "").strip()
        if entry.get("self_seen") is True:
            entry["selection"], entry["reason"] = "excluded", "self_seen"
            continue
        # A locally assigned identifier is common for CDP. Preserve as evidence.
        if (entry.get("chassis_type") or "").lower() == "local":
            entry["selection"], entry["reason"] = "excluded", "local_chassis_type_policy"
            continue
        if any(pat.search(value) for pat in regexes
               for value in (name, entry.get("chassis_id") or "")):
            entry["selection"], entry["reason"] = "excluded", "endpoint_name_filter"
            continue
        if port_issue:
            entry["reason"] = "ambiguous_remote_port"
            continue
        matched_ip = set().union(*(by_ip.get(ip, set()) for ip in entry["management_ips"]))
        matched_name = by_name.get(name.lower(), set()) if name else set()
        matches = matched_ip or matched_name
        if len(matches) == 1:
            entry["resolved_device"] = next(iter(matches))
            entry["resolution"] = "ip_match" if matched_ip else "exact_name_match"
            entry["selection"], entry["reason"] = "candidate", "known_inventory_device"
        elif len(matches) > 1:
            entry["reason"] = "ambiguous_inventory_match"
        elif NETWORK_HINT.search((name + " " + (entry.get("system_description") or ""))):
            entry["selection"], entry["reason"] = "candidate", "network_device_signature"
        elif "bridge" in entry["capabilities_enabled"]:
            entry["reason"] = "bridge_capability_only_needs_review"
        # The user requested that endpoints do not become graph links. Others require review.

    return {
        "schema_version": 1,
        "type": "lldp_observations",
        "platform": source.get("platform", "aruba_aoss"),
        "scan_complete": scan_complete,
        "identity": {"inventory_name": source.get("inventory_name"),
                     "management_ip": source.get("management_ip")},
        "collected_utc": source.get("collected_utc"),
        "observations": observations,
        "candidate_ids": [o["id"] for o in observations if o["selection"] == "candidate"],
        "excluded_ids": [o["id"] for o in observations if o["selection"] == "excluded"],
        "review_ids": [o["id"] for o in observations if o["selection"] == "review"],
        "stats": {
            "summary_rows": len(rows), "detail_rows": len(detailed),
            "candidates": sum(o["selection"] == "candidate" for o in observations),
            "excluded": sum(o["selection"] == "excluded" for o in observations),
            "review": sum(o["selection"] == "review" for o in observations),
        },
    }
