"""AOS-CX 6000 normalized schema v2, explicit configuration only."""
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone

PORT = r'[1-9]\d*/[1-9]\d*/[1-9]\d*'
# Validate the metadata token, not the release number.
FW = r'[A-Za-z0-9][A-Za-z0-9._+-]{0,79}'
VIDS = r'\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*'


def vlan_ids(expression):
    if not re.fullmatch(VIDS, expression):
        raise ValueError('Invalid VLAN expression')
    result = set()
    for token in expression.split(','):
        ends = list(map(int, token.split('-')))
        low, high = ends[0], ends[-1]
        if not 1 <= low <= high <= 4094:
            raise ValueError('Invalid VLAN range')
        result.update(range(low, high + 1))
    return sorted(result)


def match_value(text, label):
    m = re.search(r'(?mi)^\s*' + re.escape(label) + r'[ \t]*:[ \t]*([^\r\n]+)', text)
    return m.group(1).strip() if m else None


def port_sort(port):
    return tuple(map(int, port.split('/')))


def new_vlan():
    return dict(name=None, tagged_ports=[], untagged_ports=[], ip_address=None,
                helper_addresses=[], ip_assignment=None)


def new_interface():
    return dict(name=None, admin_enabled=None, dhcp_snooping_trust=None,
                arp_protect_trust=None, tagged_vlans=[], untagged_vlan=None,
                l2_mode=None, native_vlan=None, native_tagged=None,
                trunk_allowed_all=None, allowed_vlans=[], membership_known=False)


def parse_running(raw, *, inventory_name='', management_ip='', model=None):
    if not isinstance(raw, str) or not raw.lstrip().startswith('Current configuration:'):
        raise ValueError('Incomplete AOS-CX configuration')
    fw = re.search(r'(?m)^!Version AOS-CX (' + FW + r')\s*$', raw)
    if not fw:
        raise ValueError('Missing or malformed AOS-CX configuration version header')
    doc = dict(schema_version=2, platform='aruba_aoscx',
               identity=dict(inventory_name=inventory_name, hostname=None, management_ip=management_ip,
                             model=model, firmware=fw.group(1), serial=None),
               management={}, vlans={}, interfaces={},
               dhcp_snooping=dict(vlans=[], trusted_ports=[]), spanning_tree={},
               loop_protect=dict(ports=[]), time=dict(ntp_servers=[]),
               snmp=dict(community_count=0), parse_stats={}, warnings=[], unparsed=[])
    vlans, interfaces = doc['vlans'], doc['interfaces']
    mgmt, dhcp = doc['management'], doc['dhcp_snooping']
    context, value = None, None
    tainted = set()
    recognized = unsupported = 0
    for number, raw_line in enumerate(raw.splitlines(), 1):
        line = raw_line.strip()
        if not line or line == 'Current configuration:' or line.startswith('!'):
            continue
        global_line = not raw_line[0].isspace()
        if global_line:
            context, value = None, None
        handled = False
        if global_line:
            m = re.fullmatch(r'vlan (' + VIDS + ')', line)
            p = re.fullmatch(r'interface (' + PORT + ')', line)
            svi = re.fullmatch(r'interface vlan (\d+)', line)
            if m:
                value = vlan_ids(m.group(1))
                context = 'vlan'
                for vid in value:
                    vlans.setdefault(str(vid), new_vlan())
                handled = True
            elif p:
                value = p.group(1)
                context = 'port'
                interfaces.setdefault(value, new_interface())
                handled = True
            elif svi and 1 <= int(svi.group(1)) <= 4094:
                value = svi.group(1)
                context = 'svi'
                handled = True
            elif re.fullmatch(r'hostname [A-Za-z0-9_.-]{1,80}', line):
                doc['identity']['hostname'] = line.split()[1]
                handled = True
            elif line in ('dhcpv4-snooping', 'no dhcpv4-snooping'):
                dhcp['enabled'] = not line.startswith('no ')
                handled = True
            elif line in ('dhcpv4-snooping option 82', 'no dhcpv4-snooping option 82'):
                dhcp['option_82'] = not line.startswith('no ')
                handled = True
            elif line in ('spanning-tree', 'no spanning-tree'):
                doc['spanning_tree']['enabled'] = not line.startswith('no ')
                handled = True
            elif re.fullmatch(r'ip route 0\.0\.0\.0/0 \S+', line):
                try:
                    mgmt['default_gateway'] = str(ipaddress.IPv4Address(line.split()[-1]))
                    handled = True
                except ValueError:
                    pass
            elif re.fullmatch(r'(?:no )?https-server vrf default', line):
                mgmt['web_management_enabled'] = not line.startswith('no ')
                handled = True
            elif line == 'ntp enable':
                doc['time']['protocol'] = 'ntp'
                handled = True
            elif re.fullmatch(r'ntp server [A-Za-z0-9.:-]+(?: [A-Za-z0-9 .-]+)?', line):
                doc['time']['ntp_servers'].append(line.split()[2])
                handled = True
            elif line.startswith('snmp-server community '):
                doc['snmp']['community_count'] += 1
                handled = True
            elif (line.startswith(('user ', 'snmp-server system-contact ', 'snmp-server system-location '))
                  or line in ('ssh server vrf default', 'snmp-server vrf default')):
                # Recognized but not exported as raw values.
                handled = True
        elif context == 'vlan':
            m = re.fullmatch(r'name (.+)', line)
            if m and len(value) == 1:
                vlans[str(value[0])]['name'] = m.group(1).strip('"')
                handled = True
            elif line == 'dhcpv4-snooping':
                dhcp['vlans'].extend(value)
                handled = True
        elif context == 'svi':
            if value in vlans:
                vlan = vlans[value]
                if line.startswith('ip address '):
                    try:
                        ip = ipaddress.IPv4Interface(line.split()[2])
                        vlan['ip_address'] = str(ip)
                        vlan['ip_assignment'] = 'static'
                        if str(ip.ip) == management_ip:
                            mgmt['management_vlan'] = int(value)
                        handled = True
                    except (ValueError, IndexError):
                        pass
                elif line == 'ip dhcp':
                    vlan['ip_assignment'] = 'dhcp'
                    handled = True
                elif line == 'no ip dhcp':
                    if vlan['ip_assignment'] != 'static':
                        vlan['ip_assignment'] = 'none'
                    handled = True
                elif line in ('ipv6 dhcp', 'no ipv6 dhcp'):
                    handled = True  # IPv6 is outside this schema
                elif line.startswith('ip helper-address '):
                    try:
                        vlan['helper_addresses'].append(str(ipaddress.IPv4Address(line.split()[-1])))
                        handled = True
                    except ValueError:
                        pass
        elif context == 'port':
            iface = interfaces[value]
            access = re.fullmatch(r'vlan access (\d+)', line)
            native = re.fullmatch(r'vlan trunk native (\d+)( tag)?', line)
            allowed = re.fullmatch(r'vlan trunk allowed (all|' + VIDS + ')', line)
            if access or native or allowed:
                mode = 'access' if access else 'trunk'
                if iface['l2_mode'] not in (None, mode):
                    tainted.add(value)
                iface['l2_mode'] = mode
                if access:
                    iface['untagged_vlan'] = vlan_ids(access.group(1))[0]
                elif native:
                    iface['native_vlan'] = vlan_ids(native.group(1))[0]
                    iface['native_tagged'] = bool(native.group(2))
                else:
                    iface['trunk_allowed_all'] = allowed.group(1) == 'all'
                    iface['allowed_vlans'] = [] if iface['trunk_allowed_all'] else vlan_ids(allowed.group(1))
                handled = True
            elif line in ('shutdown', 'no shutdown'):
                iface['admin_enabled'] = line == 'no shutdown'
                handled = True
            elif line in ('dhcpv4-snooping trust', 'no dhcpv4-snooping trust'):
                iface['dhcp_snooping_trust'] = not line.startswith('no ')
                handled = True
            elif line == 'loop-protect':
                doc['loop_protect']['ports'].append(value)
                handled = True
            elif line.startswith('description '):
                iface['name'] = line[len('description '):]
                handled = True
            elif line == 'no routing':
                handled = True
            elif re.match(r'(?:no )?(?:vlan|routing|lag|interface|ip address|l2vpn)\b', line):
                tainted.add(value)
        if handled:
            recognized += 1
        else:
            unsupported += 1
            # Never export unknown CLI text; it may contain a secret.
            doc['unparsed'].append({'line': number})
    if not doc['identity']['hostname'] or not vlans or not interfaces:
        raise ValueError('Incomplete AOS-CX parsed identity/VLANs/interfaces')
    if inventory_name and doc['identity']['hostname'] != inventory_name:
        raise ValueError('AOS-CX hostname mismatch')
    available = {int(v) for v in vlans}
    for port, iface in sorted(interfaces.items(), key=lambda row: port_sort(row[0])):
        mode = iface['l2_mode']
        if mode == 'access':
            known = iface['untagged_vlan'] in available
        elif mode == 'trunk':
            native = iface['native_vlan']
            all_allowed = iface['trunk_allowed_all']
            selected = available if all_allowed else available & set(iface['allowed_vlans'])
            # Unknown if implicit defaults or a native outside the allowlist.
            known = all_allowed is not None and native in selected
            if known:
                iface['untagged_vlan'] = None if iface['native_tagged'] else native
                iface['tagged_vlans'] = sorted(selected - ({native} if not iface['native_tagged'] else set()))
        else:
            known = False
        iface['membership_known'] = bool(known and port not in tainted)
        if not iface['membership_known']:
            iface['untagged_vlan'], iface['tagged_vlans'] = None, []
        if iface['untagged_vlan'] is not None:
            vlans[str(iface['untagged_vlan'])]['untagged_ports'].append(port)
        for vid in iface['tagged_vlans']:
            vlans[str(vid)]['tagged_ports'].append(port)
        if iface['dhcp_snooping_trust'] is True:
            dhcp['trusted_ports'].append(port)
    dhcp['vlans'] = sorted(set(dhcp['vlans']))
    doc['loop_protect']['ports'] = sorted(set(doc['loop_protect']['ports']), key=port_sort)
    doc['parse_stats'] = dict(recognized_statements=recognized, unsupported_statements=unsupported,
                              command_statements=recognized + unsupported)
    return doc


def parse_snapshot(path):
    source = json.loads(path.read_text(encoding='utf-8'))
    if source.get('platform') != 'aruba_aoscx':
        raise ValueError('Wrong snapshot platform')
    cmd = source['commands']
    raw = cmd['show running-config']
    doc = parse_running(raw, inventory_name=source['inventory_name'], management_ip=source['management_ip'],
                        model=source.get('netbox_model') or None)
    version_output = cmd['show version']
    if not re.search(r'(?m)^[ \t]*AOS-CX[ \t\r]*$', version_output):
        raise ValueError('Missing AOS-CX identity in version evidence')
    version = match_value(version_output, 'Version')
    if version != doc['identity']['firmware']:
        raise ValueError('AOS-CX firmware evidence mismatch')
    doc['identity']['serial'] = match_value(cmd['show system'], 'Serial Number')
    auth = cmd['show ssh authentication-method']
    pub, pwd = (match_value(auth, 'SSH ' + k + ' authentication') for k in ('publickey', 'password'))
    if pub not in ('Enabled', 'Disabled') or pwd not in ('Enabled', 'Disabled'):
        raise ValueError('Incomplete SSH authentication evidence')
    doc['management']['ssh_login'] = ('public-key + password' if pub == pwd == 'Enabled' else
                                       'public-key' if pub == 'Enabled' else
                                       'password' if pwd == 'Enabled' else 'disabled')
    vlan_table = cmd['show vlan']
    live_vlans = set(re.findall(r'(?m)^[ \t]*(\d+)[ \t]+[^\r\n]+?[ \t]+(?:up|down)[ \t]+', vlan_table))
    if 'Interfaces' not in vlan_table or live_vlans != set(doc['vlans']):
        raise ValueError('AOS-CX VLAN evidence mismatch')
    table = cmd['show interface brief']
    physical = set(re.findall(r'(?m)^\s*(' + PORT + r')\s+', table))
    if not all(k in table for k in ('Native', 'Enabled', 'Status')) or not physical or not set(doc['interfaces']) <= physical:
        raise ValueError('AOS-CX interface evidence mismatch')
    # Omitted/default port config remains unknown, not inferred from live status.
    for p in physical - set(doc['interfaces']):
        doc['interfaces'][p] = new_interface()
    doc['metadata'] = dict(collected_utc=source['collected_utc'],
                           parsed_utc=datetime.now(timezone.utc).isoformat(),
                           raw_sha256=hashlib.sha256(raw.encode('utf-8')).hexdigest(), source_snapshot=str(path))
    return doc
