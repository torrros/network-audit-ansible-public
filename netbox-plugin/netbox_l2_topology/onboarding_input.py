"""Pure validation for the network device onboarding workflow."""
import csv
import ipaddress
import io
import re

MAX_BYTES = 65536
MAX_IPS = 256
import os
import json

NETWORKS = tuple(
    ipaddress.IPv4Network(prefix)
    for prefix in json.loads(
        os.getenv("MANAGEMENT_NETWORKS_JSON", "{}")
    ).values()
)
TEXT_FIELDS = ('hostname', 'vendor', 'platform', 'model', 'part_number', 'firmware', 'confidence')
BOOL_FIELDS = ('ssh_tcp_open', 'https_tcp_open', 'http_tcp_open', 'reachable_tcp')


def addresses(text, *, csv_file=False):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('Input too large')
    lines = [s.strip() for s in text.lstrip('\ufeff').splitlines()
             if s.strip() and not s.lstrip().startswith('#')]
    if csv_file:
        reader = csv.DictReader(io.StringIO('\n'.join(lines)), strict=True)
        columns = [x for x in (reader.fieldnames or []) if x.strip().lower() == 'ip']
        if len(columns) != 1:
            raise ValueError('CSV must have exactly one IP column')
        lines = [(r.get(columns[0]) or '').strip() for r in reader]
    result = []
    seen = set()
    for line in lines:
        if not line:
            continue
        try:
            ip = ipaddress.IPv4Address(line)
        except ValueError:
            raise ValueError('Enter individual IPv4 addresses, not ranges or hostnames') from None
        if not any(ip in net and ip not in (net.network_address, net.broadcast_address) for net in NETWORKS):
            raise ValueError('Address outside configured management networks')
        if str(ip) not in seen:
            seen.add(str(ip))
            result.append(str(ip))
    if not 1 <= len(result) <= MAX_IPS:
        raise ValueError('Enter 1–256 unique IPv4 addresses')
    return result


def discovery_rows(rows, expected):
    """Whitelist UI fields. Never retain SNMP credentials, raw CLI or error text."""
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError('Incomplete discovery result')
    by_ip = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Invalid discovery row')
        ip = row.get('ip')
        if not isinstance(ip, str) or ip not in expected or ip in by_ip:
            raise ValueError('Unexpected or duplicate result address')
        status = row.get('snmp_status')
        if not isinstance(status, str) or len(status) > 32:
            raise ValueError('Invalid SNMP status')
        clean = {'ip': ip, 'snmp_status': status}
        for field in TEXT_FIELDS:
            value = row.get(field)
            clean[field] = value[:255] if isinstance(value, str) else ''
        for field in BOOL_FIELDS:
            clean[field] = row.get(field) is True
        by_ip[ip] = clean
    return [by_ip[ip] for ip in expected]


def hostname(row):
    raw = str(row.get('hostname') or '').strip()
    match = re.match(r'^\(([^()]+)\)', raw)
    return match.group(1).strip() if match else raw
