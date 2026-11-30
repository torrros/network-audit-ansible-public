#!/usr/bin/env python3
"""Discovery v1.1 — read-only identification from an explicit IPv4 list.

Needs net-snmp's snmpget. Does not change switches or NetBox.
Run: python3 discovery/discovery.py (from anywhere).
"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


# ===================== НАЛАШТУВАННЯ =====================
PROJECT_DIR = Path(__file__).resolve().parent.parent
IP_FILE = PROJECT_DIR / "inputs" / "ips.txt"
OUTPUT_DIR = PROJECT_DIR / "outputs"
WORKERS = 4
TIMEOUT = 2                  # секунди для кожного SNMP-запиту і TCP-порту
import os

SNMP_COMMUNITY = os.getenv("SNMP_COMMUNITY", "").strip()
SNMP_COMMUNITIES = [SNMP_COMMUNITY] if SNMP_COMMUNITY else []
TCP_PORTS = (22, 443, 80)
MAX_IPS = 256
CISCO_ENTITY_PID_OID = "1.3.6.1.2.1.47.1.1.1.1.13"  # entPhysicalModelName
CISCO_ENTITY_LIMIT = 128  # safety cap for inventory table rows
# ========================================================

OIDS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
}

CSV_FIELDS = (
    "ip", "reachable_tcp", "ssh_tcp_open", "https_tcp_open", "http_tcp_open",
    "snmp_status", "snmp_profile", "vendor", "platform", "model",
    "part_number", "firmware", "cisco_member_count", "cisco_members", "cisco_inventory_status", "hostname", "sysObjectID", "sysDescr", "confidence", "error",
)


def load_ips(path: Path) -> list[str]:
    if not path.is_file():
        raise ValueError(f"Файл IP не знайдено: {path}")
    useful = [s.strip() for s in path.read_text(encoding="utf-8-sig").splitlines()
              if s.strip() and not s.lstrip().startswith("#")]
    if not useful:
        raise ValueError(f"Список IP порожній: {path}")

    if path.suffix.lower() == ".csv":
        reader = csv.DictReader(useful)
        col = next((x for x in (reader.fieldnames or []) if x.strip().lower() == "ip"), None)
        if col is None:
            raise ValueError("У CSV потрібен стовпець 'IP' або 'ip'")
        candidates = [row[col].strip() for row in reader if row.get(col) and row[col].strip()]
    else:
        candidates = useful

    result, seen = [], set()
    for item in candidates:
        try:
            address = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ValueError(f"Некоректна IP-адреса: {item}") from exc
        if address.version != 4:
            raise ValueError(f"Підтримуються лише IPv4-адреси: {item}")
        value = str(address)
        if value not in seen:
            seen.add(value)
            result.append(value)
    if len(result) > MAX_IPS:
        raise ValueError(f"Максимум {MAX_IPS} IP за один запуск")
    return result


def parse_snmp_value(text: str) -> str | None:
    value = text.strip()
    if not value or any(x in value.lower() for x in (
        "no such object", "no such instance", "timeout:", "no more variables"
    )):
        return None
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return " ".join(value.split()) or None


def normalize_oid(value: str | None) -> str:
    """snmpget can return `.1.3...`, `iso.3.6...`, or `1.3...`."""
    if not value:
        return ""
    value = value.strip().lstrip(".")
    if value.startswith("iso."):
        value = "1." + value[4:]
    return value


def detect_identity(descr: str | None, oid: str | None) -> dict:
    """Identify equipment conservatively using sysDescr and sysObjectID.

    Values are discovery candidates, not proof of a particular hardware revision.
    Keep the original sysDescr for later verification and NetBox matching.
    """
    description = descr or ""
    d = description.lower()
    o = normalize_oid(oid)

    vendor = None
    if re.search(r"\b(cisco|catalyst)\b", d) or o.startswith("1.3.6.1.4.1.9."):
        vendor = "Cisco"
    elif "d-link" in d or "dlink" in d or o.startswith("1.3.6.1.4.1.171."):
        vendor = "D-Link"
    elif (any(x in d for x in ("aruba", "procurve", "hewlett", "hpe ", "hp "))
          or o.startswith(("1.3.6.1.4.1.11.", "1.3.6.1.4.1.14823.",
                           "1.3.6.1.4.1.47196."))):
        vendor = "HPE/Aruba"

    # Hardware product number is more precise than a series name.
    part_number = None
    if vendor == "HPE/Aruba":
        match = re.search(r"\b(?:J\d{4}[A-Z]|R\d[A-Z0-9]{3}[A-Z])\b", description, re.I)
        if match:
            part_number = match.group(0).upper()

    platform = None
    if vendor == "Cisco":
        platform = "cisco_ios_candidate"  # classic IOS only confirmed later via CLI
    elif vendor == "D-Link":
        platform = "dlink_legacy_candidate"
    elif vendor == "HPE/Aruba":
        # Aruba CX 6000 sysDescr often says 'HPE ANW R8N88B 6000 ... PL.10.x'
        cx = (bool(re.search(r"\b(?:aos-cx|arubaos-cx|aruba\s+cx)\b", d))
              or bool(re.search(r"\b6000\b.*\b(?:pl\.10\.|fl\.10\.)", d))
              or bool(re.search(r"\b(?:pl|fl)\.10\.\d", d)))
        platform = "aruba_aoscx_candidate" if cx else "aruba_aoss_or_procurve_candidate"

    model = None
    if vendor == "D-Link":
        match = re.search(r"\b(?:DES|DGS)-\d+(?:-\d+[A-Z]*)?\b", description, re.I)
        if match:
            model = match.group(0).upper()
    elif vendor == "Cisco":
        match = re.search(r"\b(?:WS-C\d+[A-Z0-9-]*|C\d{4}[A-Z0-9-]*)\b", description, re.I)
        if match:
            model = match.group(0).upper()
    elif vendor == "HPE/Aruba":
        # Include port and PoE suffixes from the actual sysDescr where present.
        match = re.search(r"\b2530-\d+(?:G)?(?:-PoEP|-PoE\+?|P)?\b", description, re.I)
        if match:
            model = match.group(0).upper().replace("POEP", "PoEP")
        else:
            match = re.search(r"\b6000\s+\d+G\s+\d+(?:F|SFP)\b", description, re.I)
            if match:
                model = " ".join(match.group(0).upper().split())
            elif re.search(r"\b6000\b", description):
                model = "6000"  # series only
            elif part_number == "J4900B" and re.search(r"\bProCurve\s+J4900B\s+Switch\s+2626\b", description, re.I):
                # Observed legacy ProCurve 2626 sysDescr; not an Aruba 2530 target.
                model = "2626"

    firmware = None
    patterns = (
        r"\brevision\s+([A-Z]{1,3}\.\d+(?:\.\d+)+)",  # AOS-S: YB.16.11.0021
        r"\b((?:PL|FL|LL|GL)\.10\.\d+(?:\.\d+)+)\b",  # CX: PL.10.16.1010
        r"\b(?:software|firmware)\s+(?:version|build)\s*[:=]?\s*([\w.()-]+)",
        r"\b(?:version|release)\s*[:=]?\s*([A-Z]?\d[\w.()-]+)",
    )
    for pattern in patterns:
        match = re.search(pattern, description, re.I)
        if match:
            firmware = match.group(1)
            break

    if not vendor:
        confidence = "unknown"
    elif model and firmware and part_number:
        confidence = "model_part_firmware"
    elif model and firmware:
        confidence = "model_firmware"
    elif model:
        confidence = "model_candidate"
    else:
        confidence = "identified_vendor"

    return {
        "vendor": vendor,
        "platform": platform,
        "model": model,
        "part_number": part_number,
        "firmware": firmware,
        "confidence": confidence,
    }


def tcp_check(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=min(float(TIMEOUT), 2.0)):
            return True
    except OSError:
        return False



def run_snmp(cmd, community, timeout):
    import os
    import tempfile

    if not re.fullmatch(r"[A-Za-z0-9_.@%+=:-]+", community):
        raise ValueError("Invalid SNMP community format")

    with tempfile.TemporaryDirectory(prefix="snmp-") as folder:
        config = Path(folder) / "snmp.conf"
        fd = os.open(
            config,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(fd, "w") as f:
            f.write("defCommunity " + community + "\n")

        env = os.environ.copy()
        env.pop("SNMP_COMMUNITY", None)
        env["SNMPCONFPATH"] = folder

        return subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )


def snmp_get(ip: str, oid: str, community: str) -> str | None:
    cmd = ["snmpget", "-v2c", "-t", str(TIMEOUT),
           "-r", "0", "-On", "-Oqv", ip, oid]
    try:
        proc = run_snmp(cmd, community, TIMEOUT + 2)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    return parse_snmp_value(proc.stdout)



def cisco_entity_inventory(ip: str, community: str) -> dict:
    """Read-only ENTITY-MIB lookup of Cisco member PIDs. No model guessing."""
    cmd = ["snmpwalk", "-v2c", "-t", str(TIMEOUT),
           "-r", "0", "-On", ip, CISCO_ENTITY_PID_OID]
    try:
        proc = run_snmp(cmd, community, max(5, TIMEOUT * 5))
    except (OSError, subprocess.TimeoutExpired):
        return {"cisco_inventory_status": "unavailable", "cisco_members": [],
                "cisco_member_count": 0}
    members = []
    prefix = "." + CISCO_ENTITY_PID_OID + "."
    for line in proc.stdout.splitlines():
        if len(members) >= CISCO_ENTITY_LIMIT:
            return {"cisco_inventory_status": "truncated",
                    "cisco_members": members, "cisco_member_count": len(members)}
        if not line.startswith(prefix):
            continue
        index, _, raw = line[len(prefix):].partition(" = ")
        if not index.isdigit() or not raw:
            continue
        value = re.sub(r"^(?:STRING|Hex-STRING|OID):\s*", "", raw).strip().strip('"')
        # Cisco PID often WS-C... or C...; require literal hardware SKU, not a label.
        if re.fullmatch(r"(?:WS-C|C\d{3,4}|IE-|N[0-9]K-|ME-)[A-Za-z0-9_.-]+", value, re.I):
            members.append({"entity_index": int(index), "part_number": value.upper()})
    if proc.returncode and not members:
        status = "unavailable"
    else:
        status = "ok" if members else "no_pid"
    return {"cisco_inventory_status": status, "cisco_members": members,
            "cisco_member_count": len(members)}


def scan_ip(ip: str) -> dict:
    result = {"ip": ip}
    for port in TCP_PORTS:
        key = {22: "ssh_tcp_open", 443: "https_tcp_open", 80: "http_tcp_open"}.get(port)
        if key:
            result[key] = tcp_check(ip, port)
    result["reachable_tcp"] = any(result.get(k, False) for k in (
        "ssh_tcp_open", "https_tcp_open", "http_tcp_open"
    ))

    snmp = dict.fromkeys(OIDS, None)
    result["snmp_profile"] = None
    for index, community in enumerate(SNMP_COMMUNITIES, start=1):
        # Спочатку мінімальна SNMP-перевірка; не виводимо community у звіти.
        identifier = snmp_get(ip, OIDS["sysObjectID"], community)
        if not identifier:
            continue
        result["snmp_profile"] = f"community_{index}"
        snmp["sysObjectID"] = normalize_oid(identifier)
        for key in ("sysDescr", "sysName"):
            snmp[key] = snmp_get(ip, OIDS[key], community)
        break

    result.update(snmp)
    result["snmp_status"] = "responding" if any(snmp.values()) else "no_response"
    result["hostname"] = snmp["sysName"]
    result.update(detect_identity(snmp["sysDescr"], snmp["sysObjectID"]))
    if result["vendor"] == "Cisco" and result["snmp_profile"]:
        index = int(result["snmp_profile"].split("_")[-1]) - 1
        details = cisco_entity_inventory(ip, SNMP_COMMUNITIES[index])
        result.update(details)
        # Exactly one physical member: the observed PID is safe to import.
        if details["cisco_inventory_status"] == "ok" and details["cisco_member_count"] == 1:
            pid = details["cisco_members"][0]["part_number"]
            result["part_number"] = pid
            result["model"] = pid
            result["confidence"] = "verified_entity_mib"
        elif details["cisco_member_count"] > 1:
            result["confidence"] = "cisco_stack_review"
    result["error"] = ("" if result["snmp_status"] == "responding"
                       else "SNMP недоступний або community не підійшли")
    return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="SNMP discovery мережевих пристроїв"
    )
    parser.add_argument(
        "-input", "--input",
        type=Path,
        default=IP_FILE,
        help="Файл зі списком IP-адрес (типово inputs/ips.txt)"
    )
    parser.add_argument('--output-dir', type=Path, default=OUTPUT_DIR,
                        help='Output directory (default: project outputs)')
    args = parser.parse_args()
    if not 1 <= WORKERS <= 8 or not 1 <= TIMEOUT <= 10:
        print("Помилка: WORKERS = 1..8, TIMEOUT = 1..10", file=__import__("sys").stderr)
        return 1
    if not SNMP_COMMUNITIES or not all(SNMP_COMMUNITIES):
        print("Помилка: задайте SNMP_COMMUNITIES", file=__import__("sys").stderr)
        return 1
    if not shutil.which("snmpget"):
        print("Не знайдено snmpget. В Ubuntu: sudo apt install snmp")
        return 1
    try:
        ips = load_ips(args.input)
    except ValueError as exc:
        print(f"Помилка: {exc}")
        return 1

    started = datetime.now(timezone.utc).isoformat()
    collected = {}
    print(f"Починаємо: {len(ips)} IP | workers={WORKERS} | timeout={TIMEOUT}s")
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(scan_ip, ip): ip for ip in ips}
        for future in as_completed(futures):
            ip = futures[future]
            try:
                collected[ip] = future.result()
            except Exception as exc:
                collected[ip] = {
                    "ip": ip, "snmp_status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            entry = collected[ip]
            print(f"{ip}: {entry.get('vendor') or 'Unknown'} | "
                  f"{entry.get('hostname') or '-'} | {entry.get('snmp_status')}")

    rows = [collected[ip] for ip in ips]
    args.output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = args.output_dir / f"discovery_{stamp}.json"
    csv_path = args.output_dir / f"discovery_{stamp}.csv"
    err_path = args.output_dir / f"discovery_errors_{stamp}.json"
    json_path.write_text(json.dumps({"started_utc": started, "results": rows},
                                    ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    errors = [row for row in rows if row.get("error")]
    err_path.write_text(json.dumps(errors, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    replies = sum(row.get("snmp_status") == "responding" for row in rows)
    print(f"SNMP replies: {replies}/{len(rows)}")
    print(f"Результати: {json_path}, {csv_path}, {err_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
