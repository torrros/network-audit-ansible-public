"""Presentation-only helpers for Aruba actual configuration snapshots."""
import difflib
import re


def natural_key(value):
    value = str(value)
    if value.isascii() and value.isdigit():
        return (0, int(value))
    if '/' in value and all(p.isascii() and p.isdigit() for p in value.split('/')):
        return (1, tuple(map(int, value.split('/'))))
    cisco = re.fullmatch(r'(FastEthernet|GigabitEthernet)0/(\d+)', value)
    if cisco:
        return (2, 0 if cisco[1] == 'FastEthernet' else 1, int(cisco[2]))
    return (3, value.casefold())


def ranges(values):
    """Compact numeric identifiers; do not infer missing members."""
    if values is None:
        return '—'
    numbers = sorted({v for v in values if type(v) is int})
    other = sorted({str(v) for v in values if type(v) is not int}, key=natural_key)
    parts = []
    if numbers:
        start = end = numbers[0]
        for n in numbers[1:]:
            if n == end + 1:
                end = n
            else:
                parts.append(str(start) if start == end else f'{start}–{end}')
                start = end = n
        parts.append(str(start) if start == end else f'{start}–{end}')
    return ', '.join(parts + other) or '—'


def field(label, value, *, compact=False):
    tone = 'secondary'
    if value is True:
        value, tone = 'Enabled', 'success'
    elif value is False:
        value, tone = 'Disabled', 'secondary'
    elif value is None:
        value = '—'
    elif isinstance(value, list):
        value = ranges(value) if compact else ', '.join(map(str, value)) or 'None listed'
    return {'label': label, 'value': value, 'tone': tone}


def group(title, data, fields):
    return {'title': title, 'fields': [field(label, data.get(key), compact=compact)
                                      for key, label, compact in fields]}


def membership_state(doc, group_name, key, port):
    """Show observed positive membership, not inferred negative defaults."""
    values = doc.get(group_name, {}).get(key, [])
    member = port if doc.get('platform') == 'aruba_aoscx' else (int(port) if port.isdigit() else None)
    return 'Configured' if member is not None and member in values else '—'


def trust(value):
    return 'Trusted' if value is True else 'Untrusted' if value is False else '—'


def build_display(doc):
    cisco = doc.get('platform') == 'cisco_ios'
    vlans = []
    for vid, vlan in sorted(doc.get('vlans', {}).items(), key=lambda row: natural_key(row[0])):
        svi = doc.get('svis', {}).get(vid, {})
        vlans.append({'vid': vid, 'name': vlan.get('name'),
                      'reserved': vlan.get('system_reserved'), 'vlan_status': vlan.get('status'), 'tagged': ranges(vlan.get('tagged_ports')),
                      'untagged': ranges(vlan.get('untagged_ports')), 'ip': svi.get('ip_address') if cisco else vlan.get('ip_address'),
                      'assignment': svi.get('ip_assignment') if cisco else vlan.get('ip_assignment'),
                      'helpers': ', '.join((svi.get('helper_addresses') if cisco else vlan.get('helper_addresses')) or []),
                      'tagged_count': len(vlan.get('tagged_ports') or []),
                      'untagged_count': len(vlan.get('untagged_ports') or [])})
    ports = []
    for port, iface in sorted(doc.get('interfaces', {}).items(), key=lambda row: natural_key(row[0])):
        tagged = iface.get('tagged_vlans') or []
        cfg = iface.get('configured', {})
        security_enabled = cfg.get('port_security_enabled')
        ports.append({'port': port,
                      'short_port': port.replace('FastEthernet', 'Fa').replace('GigabitEthernet', 'Gi') if cisco else port,
                      'configured': cfg,
                      'configured_allowed': ('All (1–4094)' if cfg.get('trunk_allowed_all') is True else
                                             (ranges(cfg.get('trunk_allowed_vlans')) if cfg.get('trunk_allowed_vlans') else 'None')
                                             if cfg.get('trunk_allowed_all') is False else 'Unknown'),
                      'portfast_state': field('PortFast', cfg.get('portfast'))['value'],
                      'bpduguard_state': field('BPDU Guard', cfg.get('bpduguard'))['value'], 'untagged': iface.get('untagged_vlan'), 'tagged': tagged,
                      'tagged_display': ranges(tagged),
                      'name': iface.get('name'), 'l2_mode': iface.get('l2_mode'),
                      'trunk_allowed_all': iface.get('trunk_allowed_all'),
                      'native_vlan': iface.get('native_vlan'), 'native_tagged': iface.get('native_tagged'),
                      'membership_known': iface.get('membership_known'),
                      'cisco': doc.get('platform') == 'cisco_ios',
                      'admin_mode': iface.get('admin_mode'), 'oper_status': iface.get('oper_status'),
                      'allowed_display': ('All (1–4094)' if iface.get('trunk_allowed_all') is True else
                                          ranges(iface.get('allowed_vlans')) if iface.get('trunk_allowed_all') is False else 'Unknown'),
                      'active_display': ranges(iface.get('active_vlans')),
                      'forwarding_display': ranges(iface.get('forwarding_vlans')),
                      'admin': field('Admin state', iface.get('admin_enabled')),
                      'dhcp': trust(cfg.get('dhcp_snooping_trust') if cisco else iface.get('dhcp_snooping_trust')),
                      'arp': trust(iface.get('arp_protect_trust')),
                      'mdix': iface.get('mdix_mode'),
                      'loop': membership_state(doc, 'loop_protect', 'ports', port),
                      'learn_mode': (field('Port Security', security_enabled)['value'] if cisco else
                                     doc.get('port_security', {}).get(port, {}).get('learn_mode'))})
    security = [
        group('DHCP Snooping', doc.get('dhcp_snooping', {}), [
            ('enabled', 'Status', False), ('option_82', 'Option 82', False),
            ('option_82_remote_id', 'Option 82 remote ID', False),
            ('option_82_untrusted_policy', 'Option 82 policy', False),
            ('verify_mac', 'Verify MAC', False), ('authorized_servers', 'Authorized servers', False),
            ('rate_limit_pps', 'Rate limit (pps)', False),
            ('vlans', 'Protected VLANs', True), ('trusted_ports', 'Trusted ports', True)]),
        group('Spanning Tree', doc.get('spanning_tree', {}), [
            ('enabled', 'Status', False), ('mode', 'Mode', False), ('disabled_vlans', 'Disabled VLANs', True)]),
        group('Loop Protect', doc.get('loop_protect', {}), [
            ('ports', 'Protected ports', True), ('disable_timer', 'Disable timer', False),
            ('mode', 'Mode', False), ('vlans', 'Protected VLANs', True),
            ('transmit_interval', 'Transmit interval (s)', False), ('trap_loop_detected', 'SNMP trap', False)]),
        group('ARP Protect', doc.get('arp_protect', {}), [
            ('enabled', 'Status', False), ('vlans', 'Protected VLANs', True),
            ('trusted_ports', 'Trusted ports', True), ('validation', 'Validation checks', False)]),
        group('MAC Security', doc.get('mac_security', {}), [
            ('locked_out_macs', 'Locked-out MAC addresses', False)]),
    ]
    dhcp = doc.get('dhcp_snooping', {})
    if dhcp.get('database'):
        security.append(group('DHCP binding database', dhcp['database'], [
            ('file', 'File', False), ('delay', 'Write delay (s)', False), ('timeout', 'Timeout (s)', False)]))
    for title, settings in (
        ('DHCP max bindings per port', dhcp.get('max_bindings', {})),
        ('Loop Protect receiver actions', doc.get('loop_protect', {}).get('receiver_actions', {})),
    ):
        if settings:
            security.append({'title': title, 'fields': [field('Port ' + port, val)
                              for port, val in sorted(settings.items(), key=lambda row: natural_key(row[0]))]})
    for port, settings in sorted(doc.get('spanning_tree', {}).get('port_settings', {}).items(),
                                 key=lambda row: natural_key(row[0])):
        security.append(group('STP port ' + port, settings, [
            (k, k.replace('_', ' '), False) for k in sorted(settings)]))
    management = [
        group('Identity', doc.get('identity', {}), [
            ('hostname', 'Hostname', False), ('inventory_name', 'Inventory name', False),
            ('model', 'Model / part number', False), ('serial', 'Serial number', False),
            ('firmware', 'Firmware', False), ('management_ip', 'Management IP', False)]),
        group('Management', doc.get('management', {}), [
            ('default_gateway', 'Default gateway', False), ('management_vlan', 'Management VLAN', False),
            ('primary_vlan', 'Primary VLAN', False), ('ssh_login', 'SSH authentication', False),
            ('ssh_filetransfer', 'SSH file transfer', False), ('telnet_enabled', 'Telnet', False),
            ('web_management_enabled', 'Web management', False),
            ('max_vlans', 'Maximum VLANs', False), ('tftp_client_enabled', 'TFTP client', False),
            ('unsupported_transceiver_allowed', 'Unsupported transceivers', False)]),
        group('Time', doc.get('time', {}), [
            ('protocol', 'Time protocol', False), ('sntp_mode', 'SNTP mode', False),
            ('ntp_servers', 'NTP servers', False), ('timezone_minutes', 'Timezone offset (min)', False)]),
        group('Syslog', doc.get('syslog', {}), [
            ('servers', 'Servers', False), ('facility', 'Facility', False)]),
        group('Aruba Activate', doc.get('activate', {}), [
            ('software_update_enabled', 'Software update', False),
            ('provision_enabled', 'Provisioning', False)]),
        group('SNMP', doc.get('snmp', {}), [
            ('community_count', 'Community count', False), ('community_privileges', 'Privileges', False)]),
    ]
    if doc.get('platform') == 'cisco_ios':
        management = [management[0],
            group('Cisco IOS management', doc.get('management', {}), [
                ('startup_state', 'Running vs startup', False), ('ssh_version', 'SSH version', False),
                ('max_vlans', 'Maximum VLANs', False)]),
            group('VTP', doc.get('vtp', {}), [('mode','Operating mode',False),
                ('revision','Configuration revision',False), ('vlan_count','Existing VLANs',False)]),
            group('EtherChannel', doc.get('etherchannel', {}), [('group_count','Channel groups',False)])]
        if doc.get('configured_management'):
            management.append(group('Configured management', doc['configured_management'], [
                ('default_gateway','Default gateway',False),
                ('configured_stp_mode','Configured STP mode',False),
                ('configured_vtp_mode','Configured VTP mode',False), ('native_tagged','Native VLAN tagging',False)]))
        for vid, svi in sorted(doc.get('svis', {}).items(), key=lambda row: natural_key(row[0])):
            management.append(group('SVI VLAN ' + vid, svi, [
                ('ip_address','IPv4 address',False), ('ip_assignment','IP assignment',False),
                ('admin_enabled','Explicit administrative state',False), ('helper_addresses','DHCP helpers',False)]))
        security = [
            group('DHCP Snooping', doc.get('dhcp_snooping', {}), [
                ('enabled','Status',False), ('option_82','Option 82 setting',False),
                ('vlans','Configured VLANs',True), ('operational_vlans','Operational VLANs',True)]),
            group('Spanning Tree', doc.get('spanning_tree', {}), [('mode','Observed mode',False)])]
    for name, profile in sorted(doc.get('device_profiles', {}).items()):
        management.append(group('Device profile: ' + name, profile, [('cos', 'Class of Service', False)]))
    cisco_security = [
        {'port': p['port'], 'mode': p['learn_mode'], 'address_limit': p['configured'].get('port_security_maximum'),
         'action': p['configured'].get('port_security_violation'), 'mac_addresses': ''}
        for p in ports if any(p['configured'].get(k) is not None for k in
                             ('port_security_enabled','port_security_maximum','port_security_violation'))]
    return {'vlans': vlans, 'ports': ports, 'security_groups': security, 'management_groups': management,
            'is_cisco': cisco, 'statement_count': doc.get('parse_stats', {}).get('command_statements'),
            'port_security': cisco_security if cisco else [{'port': port, 'mode': data.get('learn_mode'),
                               'address_limit': data.get('address_limit'), 'action': data.get('action'),
                               'mac_addresses': ', '.join(data.get('mac_addresses', []))}
                              for port, data in sorted(doc.get('port_security', {}).items(),
                                                       key=lambda row: natural_key(row[0]))],
            'unsupported': doc.get('parse_stats', {}).get('unsupported_statements'),
            'recognized': doc.get('parse_stats', {}).get('recognized_statements'),
            'dhcp_status': field('DHCP Snooping', doc.get('dhcp_snooping', {}).get('enabled')),
            'stp_status': field('Spanning Tree', doc.get('spanning_tree', {}).get('mode' if cisco else 'enabled')),
            'protected_count': len(doc.get('loop_protect', {}).get('ports') or [])}


def diff_lines(old, new, old_id, new_id):
    """Render a unified diff without marking config text safe HTML."""
    lines = []
    for line in difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                     fromfile=f'snapshot-{old_id}', tofile=f'snapshot-{new_id}', lineterm=''):
        kind = ('header' if line.startswith(('--- ', '+++ ', '@@')) else
                'added' if line.startswith('+') else 'removed' if line.startswith('-') else 'context')
        lines.append({'kind': kind, 'text': line.rstrip('\r\n')})
    return lines
