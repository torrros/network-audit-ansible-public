"""Parse the AOS-CX summary/detail pair; reject incomplete or inconsistent scans."""
import ipaddress
import re
from collections import Counter

PORT = r'[1-9]\d*/[1-9]\d*/[1-9]\d*'
FIELD = re.compile(r'^[ \t]*([A-Za-z][A-Za-z0-9 -]*?)[ \t]*:[ \t]*(.*?)[ \t]*$')


def count(text):
    if not isinstance(text, str) or 'LLDP Neighbor Information' not in text:
        raise ValueError('Missing AOS-CX LLDP header')
    matches = re.findall(r'(?m)^Total Neighbor Entries[ \t]*:[ \t]*(\d+)[ \t\r]*$', text)
    if len(matches) != 1:
        raise ValueError('Missing or ambiguous LLDP neighbor count')
    return int(matches[0])


def capture_rows(source):
    if source.get('scan_complete') is not True:
        raise ValueError('Incomplete AOS-CX capture')
    cmds = source['commands']
    summary = cmds['show lldp neighbor-info']
    detail = cmds['show lldp neighbor-info detail']
    n = count(summary)
    if count(detail) != n:
        raise ValueError('LLDP neighbor count changed during capture')
    columns = ('LOCAL-PORT', 'CHASSIS-ID', 'PORT-ID', 'PORT-DESC', 'TTL', 'SYS-NAME')
    header = next((line for line in summary.splitlines()
                   if all(k in line for k in columns)), None)
    if n > 0 and header is None:
        raise ValueError('Missing LLDP summary columns')
    rows = []
    if header is not None:
        starts = [header.index(k) for k in columns]
        if starts != sorted(set(starts)):
            raise ValueError('Invalid LLDP summary columns')
        for line in summary.splitlines():
            if not re.match(r'^[ \t]*' + PORT + r'[ \t]+', line):
                continue
            values = [line[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
            port, chassis, remote, desc, ttl, _ = values
            if (not re.fullmatch(PORT, port) or not chassis or not remote
                    or '...' in chassis or not ttl.isdigit()):
                raise ValueError('Malformed LLDP summary row')
            rows.append(dict(local_port=port, chassis_id=chassis,
                             remote_port_id=remote, port_description=desc))
    blocks = re.split(r'(?m)(?=^[ \t]*Port[ \t]*:)', detail.replace('\r', ''))
    detailed = []
    for block in blocks[1:]:
        fields = {}
        addresses = []
        for line in block.splitlines():
            m = FIELD.fullmatch(line)
            if not m:
                continue
            key, value = m[1].lower(), m[2]
            if key == 'neighbor management-address':
                if value:
                    addresses.append(value)
                continue
            if key in fields and key in ('port', 'neighbor entries', 'neighbor chassis-id', 'neighbor port-id', 'neighbor system-name'):
                raise ValueError('Ambiguous LLDP detail fields')
            fields[key] = value
        port = fields.get('port', '')
        chassis = fields.get('neighbor chassis-id', '')
        remote = fields.get('neighbor port-id', '')
        if (not re.fullmatch(PORT, port) or fields.get('neighbor entries') != '1'
                or not chassis or not remote or '...' in chassis or '...' in remote):
            raise ValueError('Incomplete or ambiguous LLDP detail')
        management = []
        for addr in addresses:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            management.append({'type': 'ipv' + str(ip.version), 'address': str(ip)})
        def caps(key):
            return [v.strip().lower() for v in fields.get(key, '').split(',') if v.strip()]
        pvid = fields.get('neighbor port vlan id', '')
        detailed.append(dict(local_port=port, chassis_type=None, chassis_id=chassis,
                             port_type=None, remote_port_id=remote,
                             port_description=fields.get('neighbor port-desc') or None,
                             sys_name=fields.get('neighbor system-name') or None,
                             system_description=fields.get('neighbor system-description') or None,
                             pvid=int(pvid) if pvid.isdigit() else None,
                             capabilities_supported=caps('chassis capabilities available'),
                             capabilities_enabled=caps('chassis capabilities enabled'),
                             management_addresses=management,
                             management_ips=list(dict.fromkeys(a['address'] for a in management if a['type']=='ipv4')),
                             self_seen=fields.get('neighbor self-seen', '').lower() == 'yes',
                             source='detail'))
    def keys(items):
        return Counter((e['local_port'], e['chassis_id'].lower(), e['remote_port_id'].lower()) for e in items)
    if len(rows) != n or len(detailed) != n:
        raise ValueError('LLDP summary/detail identity mismatch')
    if any(v > 1 for v in keys(detailed).values()):
        raise ValueError('Duplicate LLDP detail')

    def field_agrees(short, full):
        short, full = (short or '').casefold(), (full or '').casefold()
        if short.endswith('...'):
            prefix = short[:-3].rstrip()
            return len(prefix) >= 4 and full.startswith(prefix) and len(full) > len(prefix)
        return short == full

    # The display may truncate a human-readable Port-ID. Never use the
    # truncated string as a physical port or accept an ambiguous pairing.
    used = set()
    for row in rows:
        matches = [i for i, item in enumerate(detailed)
                   if row['local_port'] == item['local_port']
                   and row['chassis_id'].casefold() == item['chassis_id'].casefold()
                   and field_agrees(row['remote_port_id'], item['remote_port_id'])
                   and field_agrees(row['port_description'], item['port_description'])]
        if len(matches) != 1 or matches[0] in used:
            raise ValueError('LLDP summary/detail identity mismatch')
        used.add(matches[0])
    return rows, detailed
