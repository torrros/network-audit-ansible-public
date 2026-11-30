#!/usr/bin/env python3
import sys
import json
import re
import os
import ipaddress

def expand_ports(port_str):
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part and part.replace("-", "").isdigit():
            s, e = map(int, part.split("-"))
            ports.extend([str(i) for i in range(s, e + 1)])
        else:
            ports.append(part)
    return ports

def sort_ports(port_set):
    return sorted(list(port_set), key=lambda x: (not x.isdigit(), int(x) if x.isdigit() else x))

def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Missing IP"}))
        return

    ip = sys.argv[1]
    raw_cfg = sys.stdin.read()

    try:
        address = ipaddress.IPv4Address(ip)
        networks = json.loads(os.environ.get("MANAGEMENT_NETWORKS_JSON", "{}"))
        matches = [
            int(vid) for vid, prefix in networks.items()
            if address in ipaddress.IPv4Network(prefix)
        ]
        if len(matches) != 1 or not 1 <= matches[0] <= 4094:
            raise ValueError("Exactly one configured management VLAN is required")
        mgmt_vlan = str(matches[0])
    except (ValueError, TypeError, AttributeError):
        print(json.dumps({"error": "Invalid or ambiguous management network configuration"}))
        return

    # 1. Знаходимо порти, де вже прописано dhcp-snooping trust
    existing_trust = set()
    interface_blocks = re.findall(
        r"^\s*interface\s+([\w,-]+)\s*\n(.*?)^\s*exit\b",
        raw_cfg,
        re.MULTILINE | re.DOTALL
    )
    for iface, body in interface_blocks:
        if re.search(r"^\s*dhcp-snooping\s+trust\b", body, re.MULTILINE):
            existing_trust.update(expand_ports(iface))

    # 2. Знаходимо дзеркальні порти (mirror-port), щоб не робити їх trust
    mirror_ports = set()
    for m in re.findall(r"^\s*mirror-port\s+([\w,-]+)", raw_cfg, re.MULTILINE):
        mirror_ports.update(expand_ports(m))

    # 3. Аналізуємо блоки VLAN
    vlan_blocks = re.findall(
        r"^\s*vlan\s+(\d+)\s*\n(.*?)^\s*exit\b",
        raw_cfg,
        re.MULTILINE | re.DOTALL
    )

    snoop_vlans = []
    all_untagged_ports = set()
    all_tagged_ports = set()

    for v_id, v_body in vlan_blocks:
        if v_id == "1":
            continue

        untagged_matches = re.findall(r"^\s*untagged\s+([\w,-]+)", v_body, re.MULTILINE)
        if untagged_matches:
            snoop_vlans.append(int(v_id))
            for um in untagged_matches:
                all_untagged_ports.update(expand_ports(um))

        tagged_matches = re.findall(r"^\s*tagged\s+([\w,-]+)", v_body, re.MULTILINE)
        for tm in tagged_matches:
            all_tagged_ports.update(expand_ports(tm))

    # Магістралі за тегами: tagged порти без клієнтських untagged і без mirror-портів
    vlan_pure_tagged = (all_tagged_ports - all_untagged_ports) - mirror_ports

    # Фінальний список Trust: поєднання вже налаштованих і виявлених магістралей
    total_trust = (existing_trust | vlan_pure_tagged) - all_untagged_ports

    print(json.dumps({
        "mgmt_vlan": mgmt_vlan,
        "trust_ports": sort_ports(total_trust),
        "snoop_vlans": sorted(snoop_vlans)
    }))

if __name__ == "__main__":
    main()
