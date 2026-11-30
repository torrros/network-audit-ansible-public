"""Cisco IOS C2 pilot: strict read-only evidence, not a VLAN execution model."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re

PORT = r'(?:Fa(?:stEthernet)?|Gi(?:gabitEthernet)?)(?:0/\d{1,2})'
EXPECTED_PORTS = {f'FastEthernet0/{n}' for n in range(1, 25)} | {'GigabitEthernet0/1', 'GigabitEthernet0/2'}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def port_name(value):
    m = re.fullmatch(PORT, value)
    require(m, 'Unsupported physical port')
    return ('FastEthernet' if value.startswith('Fa') else 'GigabitEthernet') + value[value.index('0/'):]


def vlan_ids(value):
    value = value.strip().lower()
    if value == 'none':
        return []
    if value == 'all':
        return list(range(1, 4095))
    result = set()
    for part in re.split(r'\s*,\s*', value):
        m = re.fullmatch(r'(\d{1,4})(?:-(\d{1,4}))?', part)
        require(m, 'Invalid VLAN list')
        a, b = int(m[1]), int(m[2] or m[1])
        require(1 <= a <= b <= 4094, 'Invalid VLAN interval')
        result.update(range(a, b+1))
    return sorted(result)


def field(text, pattern, *, optional=False):
    m = re.search(pattern, text, re.M | re.I)
    if not m:
        if optional:
            return None
        raise ValueError('Required CLI evidence missing')
    return m[1].strip()


def config_body(text, startup=False):
    pattern = r'^\s*Using \d+ out of \d+ bytes\s*$' if startup else r'^\s*Current configuration\s*:\s*\d+ bytes\s*$'
    m = re.search(pattern, text, re.M)
    require(m, 'Incomplete configuration header')
    lines = [x.rstrip() for x in text[m.end():].splitlines() if x.strip() and x.strip() != '!']
    require(lines and lines[-1] == 'end', 'Incomplete configuration body')
    require(sum(x.startswith('hostname ') for x in lines) == 1, 'Missing or ambiguous hostname')
    return lines


def vlan_table(text):
    require(re.search(r'^VLAN\s+Name\s+Status\s+Ports\s*$', text, re.M), 'Missing VLAN table')
    result, current = {}, None
    for line in text.splitlines():
        m = re.fullmatch(r'\s*(\d{1,4})\s+(.+?)\s+(active|act/unsup|suspend|suspended|shutdown|unsup)\s*(.*)', line)
        if m:
            vid = int(m[1])
            require(1 <= vid <= 4094 and str(vid) not in result, 'Invalid or duplicate VLAN')
            current = {'name': m[2], 'status': m[3], 'system_reserved': vid in (1,1002,1003,1004,1005),
                       'tagged_ports': [], 'untagged_ports': []}
            result[str(vid)] = current
            tail = m[4]
        elif current is not None and re.fullmatch(r'\s*' + PORT + r'(?:\s*,\s*' + PORT + r')*\s*,?\s*', line):
            tail = line
        elif not line.strip() or line.startswith('VLAN ') or re.fullmatch(r'[- ]+', line):
            continue
        else:
            raise ValueError('Unrecognized VLAN table row')
        for p in tail.strip().strip(',').split(',') if tail.strip().strip(',') else []:
            current['untagged_ports'].append(port_name(p.strip()))
    require('1' in result, 'VLAN 1 absent')
    return result


def port_table(text):
    require(re.search(r'^Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed\s+Type\s*$', text, re.M), 'Missing port status table')
    result = {}
    for line in text.splitlines():
        m = re.fullmatch(r'('+PORT+r')\s+(.*?)\s*(connected|notconnect|disabled|err-disabled|inactive|monitoring|sfpAbsent|suspended|linkFlap|notpresent)\s+(trunk|routed|\d+)\s+\S+\s+\S+\s+.+', line.strip())
        if not m:
            if not line.strip() or line.startswith('Port '):
                continue
            raise ValueError('Unrecognized interface status row')
        p = port_name(m[1])
        require(p not in result, 'Duplicate physical port')
        status, vlan = m[3], m[4]
        result[p] = {'name': m[2].strip(), 'oper_status': status, 'admin_enabled': False if status == 'disabled' else None,
                     'l2_mode': 'trunk' if vlan == 'trunk' else None, 'admin_mode': None,
                     'access_vlan': None, 'native_vlan': None, 'untagged_vlan': None, 'tagged_vlans': [],
                     'allowed_vlans': [], 'active_vlans': [], 'forwarding_vlans': [],
                     'trunk_allowed_all': None, 'membership_known': False, 'status_vlan': int(vlan) if vlan.isdigit() else None}
    require(set(result) == EXPECTED_PORTS, 'Incomplete or unsupported physical port set')
    return result


def trunk_table(text):
    headers = ('Vlans allowed on trunk', 'Vlans allowed and active in management domain',
               'Vlans in spanning tree forwarding state and not pruned')
    section = -1
    seen = set()
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith('Port '):
            if 'Native vlan' in line:
                section = -1
            else:
                require(any(line.endswith(h) for h in headers), 'Unknown trunk section')
                section = next(i for i,h in enumerate(headers) if line.endswith(h))
                seen.add(section)
            continue
        if section == -1:
            m = re.fullmatch(r'('+PORT+r')\s+\S+\s+802\.1q\s+trunking\s+(\d+)', line)
            require(m, 'Unknown operational trunk')
            p = port_name(m[1])
            require(p not in result and 1 <= int(m[2]) <= 4094, 'Duplicate trunk or invalid native VLAN')
            result[p] = {'native_vlan': int(m[2])}
        else:
            m = re.fullmatch(r'('+PORT+r')\s+(.+)', line)
            require(m, 'Invalid trunk VLAN row')
            p = port_name(m[1])
            key = ('allowed_vlans','active_vlans','forwarding_vlans')[section]
            require(p in result and key not in result[p], 'Unexpected trunk row')
            result[p][key] = vlan_ids(m[2])
    if result:
        require(seen == {0,1,2} and all(len(x)==4 for x in result.values()), 'Incomplete trunk evidence')
    return result


def switchports(text, interfaces):
    seen = set()
    for block in re.split(r'(?m)^Name:\s*', text)[1:]:
        lines = block.splitlines()
        p = port_name(lines[0].strip())
        require(p in interfaces and p not in seen, 'Invalid switchport evidence')
        seen.add(p)
        x = interfaces[p]
        x['admin_mode'] = field(block, r'^Administrative Mode:\s*(.+)$')
        operational = field(block, r'^Operational Mode:\s*(.+)$')
        x['l2_mode'] = 'trunk' if operational == 'trunk' else 'access' if operational in ('static access','access') else None
        access = field(block, r'^Access Mode VLAN:\s*(\d+)\b', optional=True)
        if access:
            x['access_vlan'] = int(access)
    require(seen == set(interfaces), 'Incomplete switchport evidence')



def configured_evidence(running, switchport_output, interfaces, vlans):
    """Count represented running-config lines, never store unsupported CLI text.

    The configured trunk view is independent of observed active membership.
    A missing explicit command is not evidence that security is disabled.
    """
    config = {}
    for p, iface in interfaces.items():
        config[p] = dict(mode=None, access_vlan=None, trunk_native_vlan=None,
                         trunk_allowed_all=None, trunk_allowed_vlans=[],
                         trunk_source=None, admin_enabled=None, port_security_enabled=None,
                         port_security_maximum=None, port_security_violation=None,
                         portfast=None, bpduguard=None, dhcp_snooping_trust=None)
        iface['configured'] = config[p]
        if iface['oper_status'] in ('connected', 'notconnect', 'err-disabled'):
            iface['admin_enabled'] = True

    svis = {}
    management = {}
    total = recognized = 0
    context = None
    port = None
    vlan_context = []
    seen_ports = set()
    native_or_allowed = set()
    unsupported_trunk = set()

    for line in running:
        text = line.strip()
        if text == 'end':
            continue
        total += 1
        ok = False
        if not line[0].isspace():
            context, port, vlan_context = None, None, []
            match = re.fullmatch(r'interface (' + PORT + r')', text)
            svi = re.fullmatch(r'interface Vlan(\d+)', text, re.I)
            vlan = re.fullmatch(r'vlan ([\d,-]+)', text)
            if match:
                port = port_name(match[1])
                require(port in interfaces and port not in seen_ports, 'Invalid configured physical port')
                seen_ports.add(port)
                context, ok = 'port', True
            elif svi and 1 <= int(svi[1]) <= 4094:
                port = str(int(svi[1]))
                require(port not in svis, 'Duplicate SVI')
                svis[port] = dict(ip_address=None, ip_assignment=None,
                                  helper_addresses=[], admin_enabled=None)
                context, ok = 'svi', True
            elif vlan:
                vlan_context = [str(v) for v in vlan_ids(vlan[1])]
                context = 'vlan'
                ok = all(v in vlans for v in vlan_context)
            elif re.fullmatch(r'hostname \S+', text):
                ok = True
            elif re.fullmatch(r'(?:no )?vlan dot1q tag native', text):
                management['native_tagged'] = not text.startswith('no ')
                ok = True
            elif re.fullmatch(r'spanning-tree mode (pvst|rapid-pvst|mst)', text):
                management['configured_stp_mode'] = text.split()[-1]
                ok = True
            elif re.fullmatch(r'vtp mode (server|client|transparent|off)', text):
                management['configured_vtp_mode'] = text.split()[-1]
                ok = True
            elif text.startswith('ip default-gateway '):
                try:
                    management['default_gateway'] = str(ipaddress.IPv4Address(text.split()[-1]))
                    ok = True
                except ValueError:
                    pass
        elif context == 'port':
            x = config[port]
            iface = interfaces[port]
            if text.startswith('description ') and len(text[12:]) <= 512 and all(ord(c) >= 32 for c in text[12:]):
                iface['name'] = text[12:]
                ok = True
            elif text in ('shutdown', 'no shutdown'):
                x['admin_enabled'] = text == 'no shutdown'
                iface['admin_enabled'] = x['admin_enabled']
                ok = True
            elif re.fullmatch(r'switchport mode (access|trunk|dynamic auto|dynamic desirable)', text):
                x['mode'] = text[16:]
                ok = True
            elif re.fullmatch(r'switchport access vlan \d+', text):
                value = int(text.split()[-1])
                if 1 <= value <= 4094:
                    x['access_vlan'] = value
                    ok = True
            elif re.fullmatch(r'switchport trunk native vlan \d+', text):
                value = int(text.split()[-1])
                if 1 <= value <= 4094:
                    x['trunk_native_vlan'] = value
                    native_or_allowed.add(port)
                    ok = True
            elif text.startswith('switchport trunk allowed vlan '):
                tail = text[len('switchport trunk allowed vlan '):]
                # Running-config usually renders the final list. Do not replay
                # incremental syntax unless a complete base is available.
                try:
                    values = vlan_ids(tail)
                except ValueError:
                    unsupported_trunk.add(port)
                else:
                    x['trunk_allowed_all'] = len(values) == 4094
                    x['trunk_allowed_vlans'] = [] if x['trunk_allowed_all'] else values
                    native_or_allowed.add(port)
                    ok = True
            elif text in ('switchport port-security', 'no switchport port-security'):
                x['port_security_enabled'] = not text.startswith('no ')
                ok = True
            elif re.fullmatch(r'switchport port-security maximum \d+', text):
                value = int(text.split()[-1])
                if 1 <= value <= 8192:
                    x['port_security_maximum'] = value
                    ok = True
            elif re.fullmatch(r'switchport port-security violation (protect|restrict|shutdown)', text):
                x['port_security_violation'] = text.split()[-1]
                ok = True
            elif text in ('spanning-tree portfast', 'spanning-tree portfast trunk',
                          'spanning-tree portfast disable', 'no spanning-tree portfast'):
                x['portfast'] = text in ('spanning-tree portfast', 'spanning-tree portfast trunk')
                ok = True
            elif text in ('spanning-tree bpduguard enable', 'spanning-tree bpduguard disable'):
                x['bpduguard'] = text.endswith('enable')
                ok = True
            elif text in ('ip dhcp snooping trust', 'no ip dhcp snooping trust'):
                x['dhcp_snooping_trust'] = not text.startswith('no ')
                ok = True
        elif context == 'svi':
            x = svis[port]
            if text in ('shutdown', 'no shutdown'):
                x['admin_enabled'] = text == 'no shutdown'
                ok = True
            elif text == 'no ip address':
                x.update(ip_address=None, ip_assignment='none')
                ok = True
            elif text == 'ip address dhcp':
                x.update(ip_address=None, ip_assignment='dhcp')
                ok = True
            elif re.fullmatch(r'ip address \S+ \S+', text):
                try:
                    ip = str(ipaddress.IPv4Interface('/'.join(text.split()[2:])))
                except ValueError:
                    pass
                else:
                    x.update(ip_address=ip, ip_assignment='static')
                    ok = True
            elif text.startswith('ip helper-address '):
                try:
                    ip = str(ipaddress.IPv4Address(text.split()[-1]))
                except ValueError:
                    pass
                else:
                    if text == 'ip helper-address ' + ip:
                        x['helper_addresses'].append(ip)
                        ok = True
        elif context == 'vlan' and text.startswith('name '):
            ok = bool(vlan_context) and all(v in vlans and vlans[v]['name'] == text[5:] for v in vlan_context)
        recognized += int(ok)

    # show interfaces switchport includes configured values even when the link
    # is down; these are not the active or forwarding VLANs from show trunk.
    for block in re.split(r'(?m)^Name:\s*', switchport_output)[1:]:
        p = port_name(block.splitlines()[0].strip())
        x = config[p]
        iface = interfaces[p]
        if iface['admin_mode'] != 'trunk' and iface['l2_mode'] != 'trunk':
            continue
        native = field(block, r'^Trunking Native Mode VLAN:\s*(\d+)\b', optional=True)
        enabled = field(block, r'^Trunking VLANs Enabled:\s*(.+)$', optional=True)
        if native and 1 <= int(native) <= 4094:
            if x['trunk_native_vlan'] is not None:
                require(x['trunk_native_vlan'] == int(native), 'Configured native VLAN mismatch')
            x['trunk_native_vlan'] = int(native)
        if enabled:
            try:
                allowed = vlan_ids(enabled)
            except ValueError:
                allowed = None
            if allowed is not None:
                all_vlans = len(allowed) == 4094
                if x['trunk_allowed_all'] is not None and p not in unsupported_trunk:
                    require(x['trunk_allowed_all'] == all_vlans and
                            x['trunk_allowed_vlans'] == ([] if all_vlans else allowed),
                            'Configured allowed VLAN mismatch')
                x.update(trunk_allowed_all=all_vlans,
                         trunk_allowed_vlans=[] if all_vlans else allowed,
                         trunk_source='switchport')
        if x['trunk_source'] is None and iface['l2_mode'] == 'trunk':
            x.update(trunk_native_vlan=iface['native_vlan'],
                     trunk_allowed_all=iface['trunk_allowed_all'],
                     trunk_allowed_vlans=list(iface['allowed_vlans']), trunk_source='operational')
        elif x['trunk_source'] is None and p in native_or_allowed and p not in unsupported_trunk:
            x['trunk_source'] = 'running-config'
        elif x['trunk_source'] is None and p in unsupported_trunk:
            x.update(trunk_allowed_all=None, trunk_allowed_vlans=[])
    return svis, management, dict(command_statements=total, recognized_statements=recognized,
                                  unsupported_statements=total-recognized)


def parse_snapshot(path):
    source = json.loads(path.read_text(encoding='utf-8'))
    require(source.get('platform') == 'cisco_ios', 'Wrong platform')
    c = source['commands']
    for value in c.values():
        require(isinstance(value, str) and not re.search(r'(?mi)^\s*%\s*(?:Invalid input|Incomplete command|Ambiguous command|Authorization failed)', value),
                'CLI error')
    raw = c['show running-config']
    running = config_body(raw)
    startup = config_body(c['show startup-config'], True)
    host = next(x[9:] for x in running if x.startswith('hostname '))
    name = source['inventory_name']
    match = re.match(r'^\(([^()]+)\)', host)
    require((match[1] if match else host.split('.')[0]).casefold() == name.casefold(), 'Hostname mismatch')
    ip = str(ipaddress.IPv4Address(source['management_ip']))
    require(any(re.fullmatch(r'\s+ip address '+re.escape(ip)+r' \d+\.\d+\.\d+\.\d+', x) for x in running),
            'Management IP missing')
    version = c['show version']
    firmware = field(version, r'^Cisco IOS Software, C2960 Software \([^()\r\n]+\), Version ([^,\s]+),')
    model = field(version, r'^\s*Model number\s*:\s*(WS-C2960[A-Z0-9-]*)\s*$', optional=True)
    if not model:
        model = field(version, r'^cisco (WS-C2960[A-Z0-9-]*)\s+\(')
    require(model.upper() == source['netbox_model'].upper() == 'WS-C2960-24TT-L', 'Unsupported model')
    require(re.search(r'\bWS-C2960-24TT-L\b', c['show inventory']), 'Inventory PID missing')
    require(re.search(r'Current privilege level is 15\b', c['show privilege']), 'Privilege mismatch')
    vlans = vlan_table(c['show vlan brief'])
    interfaces = port_table(c['show interfaces status'])
    status_trunks = {p for p, x in interfaces.items() if x['l2_mode'] == 'trunk'}
    switchports(c['show interfaces switchport'], interfaces)
    trunks = trunk_table(c['show interfaces trunk'])
    require(set(trunks) == status_trunks, 'Status/trunk table mismatch')
    require(set(trunks) == {p for p, x in interfaces.items() if x['l2_mode'] == 'trunk'}, 'Switchport/trunk table mismatch')
    # Use observed access membership, including configured down ports, separately
    # from trunk forwarding. Do not imply that a native VLAN is allowed.
    seen_access = set()
    for vid, vlan in vlans.items():
        for p in vlan['untagged_ports']:
            require(p in interfaces, 'Unknown VLAN member')
            x = interfaces[p]
            require(p not in trunks and p not in seen_access, 'Ambiguous access membership')
            seen_access.add(p)
            x['untagged_vlan'] = int(vid)
            x['membership_known'] = x['access_vlan'] == int(vid) and x['admin_mode'] == 'static access'
            if not x['membership_known']:
                x['untagged_vlan'] = None
        vlan['untagged_ports'] = [p for p in vlan['untagged_ports'] if interfaces[p]['membership_known']]
    for p, t in trunks.items():
        x = interfaces[p]
        require(x['l2_mode'] == 'trunk' and set(t['forwarding_vlans']) <= set(t['active_vlans']) <= set(t['allowed_vlans']),
                'Inconsistent trunk evidence')
        require(set(map(str,t['active_vlans'])) <= set(vlans), 'Active trunk VLAN absent from database')
        x.update(t)
        x['trunk_allowed_all'] = t['allowed_vlans'] == list(range(1,4095))
        if x['trunk_allowed_all']:
            x['allowed_vlans'] = []
        native = t['native_vlan']
        # Native tagging may be global; retain raw native/allowed/forwarding
        # evidence and make normalized membership conservative when enabled.
        native_tag = 'vlan dot1q tag native' in running
        x['membership_known'] = True
        x['untagged_vlan'] = native if native in t['active_vlans'] and not native_tag else None
        x['tagged_vlans'] = sorted(set(t['active_vlans']) - ({native} if not native_tag else set()))
        if x['untagged_vlan'] is not None:
            vlans[str(native)]['untagged_ports'].append(p)
        for vid in x['tagged_vlans']:
            vlans[str(vid)]['tagged_ports'].append(p)
    stp = c['show spanning-tree summary']
    mode = field(stp, r'^Switch is in (pvst|rapid-pvst|mst) mode')
    vtp = c['show vtp status']
    dhcp = c['show ip dhcp snooping']
    configured = field(dhcp, r'^DHCP snooping is configured on following VLANs:\s*\n([^\n]+)')
    operational = field(dhcp, r'^DHCP snooping is operational on following VLANs:\s*\n([^\n]+)')
    count = int(field(vtp, r'^Number of existing VLANs\s*:\s*(\d+)'))
    require(count == len(vlans), 'VTP/VLAN count mismatch')
    svis, configured_management, stats = configured_evidence(running, c['show interfaces switchport'], interfaces, vlans)
    return {'schema_version': 3, 'platform': 'cisco_ios',
            'svis': svis, 'configured_management': configured_management, 'parse_stats': stats,
            'identity': {'inventory_name': name, 'hostname': host, 'management_ip': ip, 'model': model.upper(), 'firmware': firmware},
            'management': {'startup_state': 'clean' if running == startup else 'dirty',
                           'ssh_version': field(c['show ip ssh'], r'^SSH Enabled\s*-\s*version\s+(\d+\.\d+)'),
                           'max_vlans': int(field(vtp, r'^Maximum VLANs supported locally\s*:\s*(\d+)'))},
            'vlans': vlans, 'interfaces': interfaces,
            'spanning_tree': {'mode': mode.lower()},
            'vtp': {'mode': field(vtp, r'^VTP Operating Mode\s*:\s*(\w+)').lower(),
                    'revision': int(field(vtp, r'^Configuration Revision\s*:\s*(\d+)')),
                    'vlan_count': count},
            'etherchannel': {'group_count': int(field(c['show etherchannel summary'], r'^Number of channel-groups in use:\s*(\d+)'))},
            'dhcp_snooping': {'enabled': field(dhcp, r'^Switch DHCP snooping is (enabled|disabled)').lower() == 'enabled',
                              'option_82': field(dhcp, r'^Insertion of option 82 is (enabled|disabled)').lower() == 'enabled',
                              'vlans': vlan_ids(configured), 'operational_vlans': vlan_ids(operational)},
            'metadata': {'collected_utc': source['collected_utc'], 'parsed_utc': datetime.now(timezone.utc).isoformat(),
                         'raw_sha256': hashlib.sha256(raw.encode('utf-8')).hexdigest()}}
