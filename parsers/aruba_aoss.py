"""Conservative ArubaOS-Switch 2530 running-config parser (schema v1).

Only recognizes explicitly present configuration statements. Missing values
remain null/unknown; unrecognized statements are retained as diagnostics.
No secrets or SNMP community strings are emitted in normalized output.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PORT_RE = re.compile(r"^\d+(?:-\d+)?(?:[, ]+\d+(?:-\d+)?)*$")


def ports(expr: str) -> list[int]:
    if not PORT_RE.fullmatch(expr.strip()):
        raise ValueError(f"Unsupported port expression: {expr!r}")
    result: set[int] = set()
    for token in re.split(r"[,\s]+", expr.strip()):
        if "-" in token:
            a, b = map(int, token.split("-"))
            if a > b or b - a > 1024:
                raise ValueError("Invalid port range")
            result.update(range(a, b + 1))
        else:
            result.add(int(token))
    return sorted(result)


# Documented Aruba 2530 security syntax, not a general CLI interpreter.
NUM_LIST = r"[0-9]+(?:-[0-9]+)?(?:[, ]+[0-9]+(?:-[0-9]+)?)*"
MAC = r"[0-9a-fA-F]{6}-[0-9a-fA-F]{6}"
LEARN_MODES = {"continuous", "static", "port-access", "configured", "limited-continuous", "limited"}
SECURITY_ACTIONS = {"none", "send-alarm", "send-disable"}


def bounded_int(text, low, high):
    if not re.fullmatch(r"[0-9]+", text):
        raise ValueError("Expected unsigned integer")
    n = int(text)
    if not low <= n <= high:
        raise ValueError("Integer outside supported range")
    return n


def numeric_list(expression, maximum):
    """Bound expansion; unlike the original port helper, allows the full VID range."""
    if not re.fullmatch(NUM_LIST, expression):
        raise ValueError("Unsupported numeric list")
    result = set()
    for token in re.split(r"[, ]+", expression):
        bounds = token.split("-")
        start = bounded_int(bounds[0], 1, maximum)
        end = bounded_int(bounds[-1], start, maximum)
        result.update(range(start, end + 1))
    return sorted(result)


def change_list(obj, key, values, remove=False):
    old = set(obj.get(key, []))
    obj[key] = sorted(old - set(values) if remove else old | set(values))


def port_security_options(doc, line):
    m = re.fullmatch(r"(no )?port-security (" + NUM_LIST + r") (.+)", line)
    if not m:
        return False
    remove, port_list, options = m.groups()
    selected = numeric_list(port_list, 256)
    tokens = options.split()
    updates, macs = {}, []
    seen = set()
    # Parse the entire line before modifying any state.
    while tokens:
        key = tokens.pop(0)
        if key in seen or not tokens:
            raise ValueError("Invalid port-security option")
        seen.add(key)
        if key == "mac-address":
            while tokens and re.fullmatch(MAC, tokens[0]):
                macs.append(tokens.pop(0).lower())
            if not macs:
                raise ValueError("Missing MAC list")
        elif remove:
            raise ValueError("Unsupported negated port-security option")
        else:
            value = tokens.pop(0)
            if key == "learn-mode" and value in LEARN_MODES:
                updates["learn_mode"] = "limited-continuous" if value == "limited" else value
            elif key == "address-limit":
                updates["address_limit"] = bounded_int(value, 1, 64)
            elif key == "action" and value in SECURITY_ACTIONS:
                updates["action"] = value
            else:
                raise ValueError("Unsupported port-security option")
    if remove and seen != {"mac-address"}:
        raise ValueError("Unsupported negated port-security command")
    for port in selected:
        state = doc["port_security"].setdefault(str(port), {})
        state.update(updates)
        if macs:
            change_list(state, "mac_addresses", macs, bool(remove))
    return True


def option_pairs(text, validators):
    """Allow documented options in any order; reject partial and duplicate fields."""
    tokens = text.split()
    if not tokens or len(tokens) % 2:
        raise ValueError("Invalid option pairs")
    out = {}
    for key, value in zip(tokens[::2], tokens[1::2]):
        if key in out or key not in validators:
            raise ValueError("Unsupported or duplicate option")
        out[key] = validators[key](value)
    return out


def choice(value, allowed):
    if value not in allowed:
        raise ValueError("Unsupported option value")
    return value


def security_interface(doc, name):
    return doc["interfaces"].setdefault(str(name), {
        "dhcp_snooping_trust": None, "arp_protect_trust": None, "mdix_mode": None})


def parse_security(doc, line, section):
    """Return True only for fully recognized, explicitly configured state."""
    neg = line.startswith("no ")
    cmd = line[3:] if neg else line
    dhcp, arp, loop, stp = (doc[k] for k in
                            ("dhcp_snooping", "arp_protect", "loop_protect", "spanning_tree"))
    if section:
        kind, identifier = section
        if kind == "vlan" and cmd == "dhcp-snooping":
            change_list(dhcp, "vlans", [int(identifier)], neg)
            return True
        if kind == "interface" and str(identifier).isdigit():
            m = re.fullmatch(r"dhcp-snooping max-bindings ([0-9]+)", cmd)
            if m and not neg:
                n = bounded_int(m.group(1), 1, 8192)
                dhcp.setdefault("max_bindings", {})[str(identifier)] = n
                return True
            if cmd == "dhcp-snooping max-bindings" and neg:
                dhcp.setdefault("max_bindings", {}).pop(str(identifier), None)
                return True
        return False

    if cmd.startswith("port-security "):
        return port_security_options(doc, line)
    if m := re.fullmatch(r"(dhcp-snooping|arp-protect) trust (" + NUM_LIST + r")", cmd):
        feature, expression = m.groups()
        selected = numeric_list(expression, 256)
        key = feature.replace("-", "_") + "_trust"
        for port in selected:
            security_interface(doc, port)[key] = not neg
        return True
    if m := re.fullmatch(r"(dhcp-snooping|arp-protect|loop-protect) vlan (" + NUM_LIST + r")", cmd):
        feature, expression = m.groups()
        change_list(doc[feature.replace("-", "_")], "vlans", numeric_list(expression, 4094), neg)
        return True
    if cmd == "dhcp-snooping verify mac":
        dhcp["verify_mac"] = not neg
        return True
    if m := re.fullmatch(r"dhcp-snooping option 82 (.+)", cmd):
        if neg:
            return False  # Do not infer reset semantics for optional subparameters.
        values = option_pairs(m.group(1), {
            "remote-id": lambda v: choice(v, {"mac", "subnet-ip", "mgmt-ip"}),
            "untrusted-policy": lambda v: choice(v, {"drop", "keep", "replace"})})
        dhcp.update({("option_82_" + k.replace("-", "_")): v for k, v in values.items()})
        return True
    if m := re.fullmatch(r"dhcp-snooping authorized-server (\S+)", cmd):
        change_list(dhcp, "authorized_servers", [str(ipaddress.IPv4Address(m.group(1)))], neg)
        return True
    if m := re.fullmatch(r"dhcp-snooping rate-limit ([0-9]+)", cmd):
        if neg:
            return False
        dhcp["rate_limit_pps"] = bounded_int(m.group(1), 1, 65535)
        return True
    if m := re.fullmatch(r"dhcp-snooping max-bindings (" + NUM_LIST + r") ([0-9]+)", cmd):
        if neg:
            return False
        selected = numeric_list(m.group(1), 256)
        n = bounded_int(m.group(2), 1, 8192)
        dhcp.setdefault("max_bindings", {}).update({str(port): n for port in selected})
        return True
    if neg and (m := re.fullmatch(r"dhcp-snooping max-bindings (" + NUM_LIST + r")", cmd)):
        for port in numeric_list(m.group(1), 256):
            dhcp.setdefault("max_bindings", {}).pop(str(port), None)
        return True
    if m := re.fullmatch(r"dhcp-snooping database (.+)", cmd):
        if neg:
            return False
        def database_file(v):
            match = re.fullmatch(r"tftp://([0-9.]+)/([A-Za-z0-9._/-]{1,63})", v)
            if not match:
                raise ValueError("Unsupported database URL")
            return "tftp://" + str(ipaddress.IPv4Address(match.group(1))) + "/" + match.group(2)
        values = option_pairs(m.group(1), {
            "file": database_file, "delay": lambda v: bounded_int(v, 15, 86400),
            "timeout": lambda v: bounded_int(v, 0, 86400)})
        dhcp.setdefault("database", {}).update(values)
        return True
    if m := re.fullmatch(r"arp-protect validate ((?:src-mac|dest-mac|ip)(?: (?:src-mac|dest-mac|ip))*)", cmd):
        change_list(arp, "validation", m.group(1).split(), neg)
        return True
    if m := re.fullmatch(r"loop-protect (" + NUM_LIST + r") receiver-action (send-disable|no-disable|send-recv-dis|recv-disable)", cmd):
        if neg:
            return False
        selected = numeric_list(m.group(1), 256)
        loop.setdefault("receiver_actions", {}).update({str(port): m.group(2) for port in selected})
        return True
    if m := re.fullmatch(r"loop-protect (" + NUM_LIST + r")", cmd):
        change_list(loop, "ports", numeric_list(m.group(1), 256), neg)
        return True
    if m := re.fullmatch(r"loop-protect mode (port|vlan)", cmd):
        if neg:
            return False
        loop["mode"] = m.group(1)
        return True
    if cmd == "loop-protect trap loop-detected":
        loop["trap_loop_detected"] = not neg
        return True
    if m := re.fullmatch(r"loop-protect (transmit-interval|disable-timer) ([0-9]+)", cmd):
        if neg:
            return False
        key, value = m.groups()
        low, high = (1, 10) if key == "transmit-interval" else (0, 604800)
        loop[key.replace("-", "_")] = bounded_int(value, low, high)
        return True
    if m := re.fullmatch(r"spanning-tree mode (mstp|rapid-pvst)", cmd):
        if neg:
            return False
        stp["mode"] = m.group(1)
        return True
    if m := re.fullmatch(r"spanning-tree (" + NUM_LIST + r") (admin-edge-port|auto-edge-port|bpdu-filter|bpdu-protection|root-guard|tcn-guard|loop-guard)", cmd):
        selected = numeric_list(m.group(1), 256)
        field = m.group(2).replace("-", "_")
        for port in selected:
            stp.setdefault("port_settings", {}).setdefault(str(port), {})[field] = not neg
        return True
    if m := re.fullmatch(r"spanning-tree (" + NUM_LIST + r") point-to-point-mac (true|false|auto)", cmd):
        if neg:
            return False
        for port in numeric_list(m.group(1), 256):
            stp.setdefault("port_settings", {}).setdefault(str(port), {})["point_to_point_mac"] = m.group(2)
        return True
    return False


def parse_running(raw: str, *, inventory_name: str = "", management_ip: str = "") -> dict[str, Any]:
    # Preserve source order and record unsupported syntax with line number.
    result: dict[str, Any] = {
        "schema_version": 1,
        "platform": "aruba_aoss",
        "identity": {"inventory_name": inventory_name, "hostname": None, "management_ip": management_ip,
                     "model": None, "firmware": None},
        "management": {"default_gateway": None, "ssh_login": None, "telnet_enabled": None,
                       "web_management_enabled": None, "primary_vlan": None, "management_vlan": None,
                       "ssh_filetransfer": None, "max_vlans": None, "tftp_client_enabled": None,
                       "unsupported_transceiver_allowed": None},
        "vlans": {}, "interfaces": {},
        "device_profiles": {},
        "activate": {"software_update_enabled": None, "provision_enabled": None},
        "dhcp_snooping": {"enabled": None, "option_82": None, "vlans": [], "trusted_ports": []},
        "spanning_tree": {"enabled": None, "disabled_vlans": []},
        "loop_protect": {"ports": [], "disable_timer": None},
        "port_security": {},
        "mac_security": {"locked_out_macs": []},
        "arp_protect": {"enabled": None, "vlans": [], "trusted_ports": []},
        "time": {"protocol": None, "sntp_mode": None, "ntp_servers": [], "timezone_minutes": None},
        "syslog": {"servers": [], "facility": None},
        "snmp": {"community_count": 0, "community_privileges": [], "contact": None, "location": None},
        "unparsed": [], "warnings": [],
    }
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    section: tuple[str, int] | tuple[str, str] | None = None
    config_started = False
    recognized = 0
    command_lines = 0

    def unknown(num: int, line: str, reason: str = "unsupported") -> None:
        # Do not leak secret-bearing unknown commands.
        safe = "[REDACTED]" if re.search(r"(?i)(password|secret|community|key-string|radius-server|tacacs-server)", line) else line
        result["unparsed"].append({"line": num, "context": section[0] if section else "global", "text": safe, "reason": reason})

    # AOS-S may wrap a long printed command on a terminal-width boundary.
    # Only merge the known spanning-tree VLAN continuation, never arbitrary lines.
    physical_lines = list(enumerate(normalized.splitlines(), 1))
    logical_lines = []
    i = 0
    while i < len(physical_lines):
        num, original = physical_lines[i]
        line = original.strip()
        if line == "spanning-tree vlan" and i + 1 < len(physical_lines):
            # YA firmware can wrap immediately after the keyword, or before
            # the final disable token. Merge only the exact recognized syntax.
            candidate = physical_lines[i + 1][1].strip()
            if re.fullmatch(r"[\d,\s-]+\s+disable", candidate):
                original += " " + candidate
                i += 1
            elif (PORT_RE.fullmatch(candidate) and i + 2 < len(physical_lines)
                  and physical_lines[i + 2][1].strip() == "disable"):
                original += " " + candidate + " disable"
                i += 2
        if re.fullmatch(r"spanning-tree vlan\s+[\d,\-\s]+", original.strip()) and i + 1 < len(physical_lines):
            next_line = physical_lines[i + 1][1].strip()
            if next_line == "disable":
                original += " disable"
                i += 1
        # When a quoted SNMP contact/location is wrapped by terminal width,
        # combine only its unterminated quoted continuation(s).
        if original.strip().startswith('snmp-server contact ') and original.count('"') % 2:
            while i + 1 < len(physical_lines) and original.count('"') % 2:
                i += 1
                original += ' ' + physical_lines[i][1].strip()
        logical_lines.append((num, original))
        i += 1

    for num, original in logical_lines:
        line = original.strip()
        if not line:
            continue
        if line == "Running configuration:":
            config_started = True
            continue
        if line.startswith(";"):
            model = re.search(r";\s*(\S+) Configuration Editor", line)
            firmware = re.search(r"Created on release #([^\s]+)", line)
            if model: result["identity"]["model"] = model.group(1)
            if firmware: result["identity"]["firmware"] = firmware.group(1)
            continue
        if not config_started:
            continue
        # Ignore trailing prompt/footer, but do not confuse a command with a prompt.
        if re.fullmatch(r"\(?[\w.-]+\)?(?:\(config\))?[#>]", line):
            continue
        if line == "exit" and section:
            section = None
            recognized += 1
            continue
        m = re.fullmatch(r"vlan\s+(\d+)", line)
        if m:
            vid = int(m.group(1))
            section = ("vlan", vid)
            result["vlans"].setdefault(str(vid), {"name": None, "tagged_ports": [], "untagged_ports": [], "ip_address": None, "helper_addresses": [], "ip_assignment": None})
            recognized += 1
            continue
        m = re.fullmatch(r"interface\s+([\w./-]+)", line)
        if m:
            section = ("interface", m.group(1))
            result["interfaces"].setdefault(m.group(1), {"dhcp_snooping_trust": None, "arp_protect_trust": None,
                                                               "mdix_mode": None})
            recognized += 1
            continue
        m = re.fullmatch(r'device-profile name "([A-Za-z0-9._/-]{1,80})"', line)
        if m and section is None:
            section = ("device_profile", m.group(1))
            result["device_profiles"].setdefault(m.group(1), {"cos": None})
            recognized += 1
            continue
        command_lines += 1
        try:
            if parse_security(result, line, section):
                pass
            elif section and section[0] == "vlan":
                vlan = result["vlans"][str(section[1])]
                if m := re.fullmatch(r'name\s+"(.*)"', line): vlan["name"] = m.group(1)
                elif m := re.fullmatch(r"(tagged|untagged|no untagged)\s+(.+)", line):
                    action, expression = m.groups()
                    values = ports(expression)
                    key = "tagged_ports" if action == "tagged" else "untagged_ports"
                    if action == "no untagged":
                        vlan[key] = sorted(set(vlan[key]) - set(values))
                    else:
                        vlan[key] = sorted(set(vlan[key]) | set(values))
                elif line == "ip address dhcp-bootp":
                    vlan["ip_assignment"] = "dhcp-bootp"
                    vlan["ip_address"] = None
                elif m := re.fullmatch(r"ip address\s+(\S+)\s+(\S+)", line):
                    vlan["ip_address"] = str(ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}"))
                    vlan["ip_assignment"] = "static"
                elif line == "no ip address":
                    vlan["ip_address"] = None
                    vlan["ip_assignment"] = "none"
                elif m := re.fullmatch(r"ip helper-address\s+(\S+)", line):
                    ip = str(ipaddress.ip_address(m.group(1)))
                    if ip not in vlan["helper_addresses"]: vlan["helper_addresses"].append(ip)
                else: unknown(num, line); continue
            elif section and section[0] == "device_profile":
                profile = result["device_profiles"][str(section[1])]
                if m := re.fullmatch(r"cos\s+([0-7])", line):
                    profile["cos"] = int(m.group(1))
                else: unknown(num, line); continue
            elif section and section[0] == "interface":
                iface = result["interfaces"][str(section[1])]
                if line in ("dhcp-snooping trust", "no dhcp-snooping trust"):
                    iface["dhcp_snooping_trust"] = not line.startswith("no ")
                elif line in ("arp-protect trust", "no arp-protect trust"):
                    iface["arp_protect_trust"] = not line.startswith("no ")
                elif line in ("enable", "disable"):
                    iface["admin_enabled"] = line == "enable"
                elif m := re.fullmatch(r'name\s+"([^"]*)"', line):
                    iface["name"] = m.group(1)
                elif m := re.fullmatch(r"mdix-mode\s+(\S+)", line): iface["mdix_mode"] = m.group(1)
                else: unknown(num, line); continue
            elif m := re.fullmatch(r"activate (software-update|provision) (enable|disable)", line):
                key = m.group(1).replace("-", "_") + "_enabled"
                result["activate"][key] = m.group(2) == "enable"
            elif m := re.fullmatch(r'hostname\s+"(.*)"', line): result["identity"]["hostname"] = m.group(1)
            elif m := re.fullmatch(r"ip default-gateway\s+(\S+)", line): result["management"]["default_gateway"] = m.group(1)
            elif m := re.fullmatch(r"max-vlans\s+(\d+)", line): result["management"]["max_vlans"] = int(m.group(1))
            elif line in ("no tftp client", "tftp client"):
                result["management"]["tftp_client_enabled"] = not line.startswith("no ")
            elif line in ("allow-unsupported-transceiver", "no allow-unsupported-transceiver"):
                result["management"]["unsupported_transceiver_allowed"] = not line.startswith("no ")
            elif m := re.fullmatch(r"primary-vlan\s+(\d+)", line): result["management"]["primary_vlan"] = int(m.group(1))
            elif m := re.fullmatch(r"management-vlan\s+(\d+)", line): result["management"]["management_vlan"] = int(m.group(1))
            elif line in ("ip ssh filetransfer", "no ip ssh filetransfer"):
                result["management"]["ssh_filetransfer"] = not line.startswith("no ")
            elif m := re.fullmatch(r"aaa authentication ssh login\s+(\S+)", line): result["management"]["ssh_login"] = m.group(1)
            elif line in ("no telnet-server", "telnet-server"): result["management"]["telnet_enabled"] = not line.startswith("no ")
            elif line in ("no web-management", "web-management"): result["management"]["web_management_enabled"] = not line.startswith("no ")
            elif line in ("dhcp-snooping", "no dhcp-snooping"): result["dhcp_snooping"]["enabled"] = not line.startswith("no ")
            elif line in ("dhcp-snooping option 82", "no dhcp-snooping option 82"):
                result["dhcp_snooping"]["option_82"] = not line.startswith("no ")
            elif line in ("spanning-tree", "no spanning-tree"): result["spanning_tree"]["enabled"] = not line.startswith("no ")
            elif m := re.fullmatch(r"spanning-tree vlan\s+([\d,\s-]+)\s+disable", line):
                result["spanning_tree"]["disabled_vlans"] = sorted(
                    set(result["spanning_tree"]["disabled_vlans"]) | set(ports(m.group(1)))
                )
            elif m := re.fullmatch(r"lockout-mac\s+([0-9a-fA-F]{6}-[0-9a-fA-F]{6})", line):
                mac = m.group(1).lower()
                if mac not in result["mac_security"]["locked_out_macs"]:
                    result["mac_security"]["locked_out_macs"].append(mac)
            elif line in ("arp-protect", "no arp-protect"): result["arp_protect"]["enabled"] = not line.startswith("no ")
            elif line == "no timesync": result["time"]["protocol"] = "disabled"
            elif m := re.fullmatch(r"timesync\s+(\S+)", line): result["time"]["protocol"] = m.group(1)
            elif m := re.fullmatch(r"sntp\s+(broadcast|unicast)", line): result["time"]["sntp_mode"] = m.group(1)
            elif m := re.fullmatch(r"ntp server\s+(\S+)(?:\s+.*)?", line): result["time"]["ntp_servers"].append(m.group(1))
            elif m := re.fullmatch(r"time timezone\s+(-?\d+)", line): result["time"]["timezone_minutes"] = int(m.group(1))
            elif m := re.fullmatch(r"logging\s+(\d+\.\d+\.\d+\.\d+)", line): result["syslog"]["servers"].append(m.group(1))
            elif m := re.fullmatch(r"logging facility\s+(\S+)", line): result["syslog"]["facility"] = m.group(1)
            elif line.startswith("snmp-server community "):
                # Parse options after the community name, not words inside the secret.
                tokens = shlex.split(line)
                if len(tokens) < 3:
                    unknown(num, line)
                    continue
                options = tokens[3:]
                result["snmp"]["community_count"] += 1
                privilege = "operator" if "operator" in options else "manager" if "manager" in options else "unspecified"
                if "unrestricted" in options:
                    privilege += "_unrestricted"
                result["snmp"]["community_privileges"].append(privilege)
            elif m := re.fullmatch(r'snmp-server contact\s+"([^"]*)"\s+location\s+"([^"]*)"', line):
                result["snmp"]["contact"], result["snmp"]["location"] = m.groups()
            elif line == "password manager": pass  # Never store passwords.
            elif line in ("no cdp run", "no dhcp-relay", "no tftp server", "no dhcp config-file-update",
                          "no dhcp image-file-update", "no dhcp tr69-acs-url", "ntp unicast", "ntp enable",
                          "aaa authentication login privilege-mode"):
                # Recognized but deferred until schema v2.
                pass
            else: unknown(num, line); continue
        except (ValueError, IndexError) as exc:
            unknown(num, line, f"parse_error:{type(exc).__name__}")
            continue
        recognized += 1

    for name, iface in result["interfaces"].items():
        if iface["dhcp_snooping_trust"] and name.isdigit():
            result["dhcp_snooping"]["trusted_ports"].append(int(name))
        if iface["arp_protect_trust"] and name.isdigit():
            result["arp_protect"]["trusted_ports"].append(int(name))
    for key in ("dhcp_snooping", "arp_protect"):
        result[key]["trusted_ports"].sort()
    # Reconcile VLAN-centric information into port-centric information.
    for vid, vlan in result["vlans"].items():
        for kind in ("tagged", "untagged"):
            for port in vlan[f"{kind}_ports"]:
                iface = result["interfaces"].setdefault(str(port), {"dhcp_snooping_trust": None,
                              "arp_protect_trust": None, "mdix_mode": None})
                iface.setdefault("tagged_vlans", [])
                iface.setdefault("untagged_vlan", None)
                if kind == "tagged": iface["tagged_vlans"].append(int(vid))
                elif iface["untagged_vlan"] is not None and iface["untagged_vlan"] != int(vid):
                    result["warnings"].append(f"Port {port} has conflicting untagged VLANs")
                else: iface["untagged_vlan"] = int(vid)
    for iface in result["interfaces"].values():
        iface.setdefault("tagged_vlans", [])
        iface.setdefault("untagged_vlan", None)
        iface.setdefault("admin_enabled", None)
        iface.setdefault("name", None)
        iface["tagged_vlans"].sort()
    if not result["vlans"]: result["warnings"].append("No VLAN sections parsed; possible incomplete capture")
    if not result["identity"]["hostname"]: result["warnings"].append("Hostname not parsed")
    result["parse_stats"] = {"recognized_statements": recognized, "unsupported_statements": len(result["unparsed"]),
                             "command_statements": command_lines}
    return result


def parse_snapshot(path: Path) -> dict[str, Any]:
    source = json.loads(path.read_text(encoding="utf-8"))
    raw = source["commands"]["show running-config"]
    parsed = parse_running(raw, inventory_name=source.get("inventory_name", ""),
                           management_ip=source.get("management_ip", ""))
    parsed["metadata"] = {"collected_utc": source.get("collected_utc"),
                          "parsed_utc": datetime.now(timezone.utc).isoformat(),
                          "raw_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                          "source_snapshot": str(path)}
    system = source["commands"].get("show system", "")
    m = re.search(r"Software revision\s*:\s*(\S+)", system)
    if m: parsed["identity"]["firmware"] = m.group(1)
    m = re.search(r"Serial Number\s*:\s*(\S+)", system)
    if m: parsed["identity"]["serial"] = m.group(1)
    return parsed
