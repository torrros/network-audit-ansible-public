"""Allowlist of known normalized Aruba v1 fields; reject arbitrary nested keys."""
import re
import ipaddress
from copy import deepcopy

STR = str
INT = int
BOOL = bool
# A scalar can be unknown (null). Lists and dictionaries must retain their shape.
SCHEMA = {
    'schema_version': INT, 'platform': STR,
    'identity': {k: STR for k in ('inventory_name', 'hostname', 'management_ip', 'model', 'firmware', 'serial')},
    'management': {
        **{k: STR for k in ('default_gateway', 'ssh_login')},
        **{k: BOOL for k in ('telnet_enabled', 'web_management_enabled', 'ssh_filetransfer',
                            'tftp_client_enabled', 'unsupported_transceiver_allowed')},
        **{k: INT for k in ('primary_vlan', 'management_vlan', 'max_vlans')},
    },
    'parse_stats': {k: INT for k in ('recognized_statements', 'unsupported_statements', 'command_statements')},
    'vlans': {'*': {'name': STR, 'tagged_ports': [INT], 'untagged_ports': [INT],
                    'ip_address': STR, 'helper_addresses': [STR], 'ip_assignment': STR}},
    'interfaces': {'*': {'dhcp_snooping_trust': BOOL, 'arp_protect_trust': BOOL,
                         'mdix_mode': STR, 'tagged_vlans': [INT], 'untagged_vlan': INT,
                         'admin_enabled': BOOL, 'name': STR}},
    'device_profiles': {'*': {'cos': INT}},
    'activate': {'software_update_enabled': BOOL, 'provision_enabled': BOOL},
    'dhcp_snooping': {'enabled': BOOL, 'option_82': BOOL, 'vlans': [INT], 'trusted_ports': [INT],
                     'verify_mac': BOOL, 'option_82_remote_id': STR, 'option_82_untrusted_policy': STR,
                     'authorized_servers': [STR], 'rate_limit_pps': INT,
                     'max_bindings': {'*': INT}, 'database': {'file': STR, 'delay': INT, 'timeout': INT}},
    'spanning_tree': {'enabled': BOOL, 'disabled_vlans': [INT], 'mode': STR,
                      'port_settings': {'*': {
                          **{k: BOOL for k in ('admin_edge_port', 'auto_edge_port', 'bpdu_filter',
                             'bpdu_protection', 'root_guard', 'tcn_guard', 'loop_guard')},
                          'point_to_point_mac': STR}}},
    'loop_protect': {'ports': [INT], 'disable_timer': INT, 'mode': STR, 'vlans': [INT],
                     'transmit_interval': INT, 'trap_loop_detected': BOOL, 'receiver_actions': {'*': STR}},
    'port_security': {'*': {'learn_mode': STR, 'address_limit': INT, 'action': STR, 'mac_addresses': [STR]}},
    'arp_protect': {'enabled': BOOL, 'vlans': [INT], 'trusted_ports': [INT], 'validation': [STR]},
    'mac_security': {'locked_out_macs': [STR]},
    'time': {'protocol': STR, 'sntp_mode': STR, 'ntp_servers': [STR], 'timezone_minutes': INT},
    'syslog': {'servers': [STR], 'facility': STR},
    'snmp': {'community_count': INT, 'community_privileges': [STR]},
}


CX_SCHEMA = deepcopy(SCHEMA)
for key in ('tagged_ports', 'untagged_ports'):
    CX_SCHEMA['vlans']['*'][key] = [STR]
for section, key in (('dhcp_snooping', 'trusted_ports'), ('arp_protect', 'trusted_ports'),
                     ('loop_protect', 'ports')):
    CX_SCHEMA[section][key] = [STR]
CX_SCHEMA['interfaces']['*'].update(l2_mode=STR, native_vlan=INT, native_tagged=BOOL,
                                      trunk_allowed_all=BOOL, allowed_vlans=[INT],
                                      membership_known=BOOL)



# Cisco schema is deliberately separate from Aruba schemas. These are observed
# memberships, not intended configuration or authorization to change VLANs.
CISCO_SCHEMA = {
    'schema_version': INT, 'platform': STR,
    'identity': {k: STR for k in ('inventory_name', 'hostname', 'management_ip', 'model', 'firmware')},
    'management': {'startup_state': STR, 'ssh_version': STR, 'max_vlans': INT},
    'vlans': {'*': {'name': STR, 'status': STR, 'system_reserved': BOOL,
                    'tagged_ports': [STR], 'untagged_ports': [STR]}},
    'interfaces': {'*': {
        **{k: STR for k in ('name', 'oper_status', 'l2_mode', 'admin_mode')},
        **{k: BOOL for k in ('admin_enabled', 'trunk_allowed_all', 'membership_known')},
        **{k: INT for k in ('access_vlan', 'native_vlan', 'untagged_vlan', 'status_vlan')},
        **{k: [INT] for k in ('tagged_vlans', 'allowed_vlans', 'active_vlans', 'forwarding_vlans')},
    }},
    'spanning_tree': {'mode': STR},
    'vtp': {'mode': STR, 'revision': INT, 'vlan_count': INT},
    'etherchannel': {'group_count': INT},
    'dhcp_snooping': {'enabled': BOOL, 'option_82': BOOL, 'vlans': [INT], 'operational_vlans': [INT]},
}

# Optional C2.10 extension: old schema-3 snapshots remain readable/valid.
CISCO_EXTENSION = {
    'svis': {'*': {'ip_address': STR, 'ip_assignment': STR, 'helper_addresses': [STR], 'admin_enabled': BOOL}},
    'configured_management': {'configured_stp_mode': STR, 'configured_vtp_mode': STR, 'default_gateway': STR, 'native_tagged': BOOL},
    'parse_stats': {k: INT for k in ('command_statements', 'recognized_statements', 'unsupported_statements')},
}
CISCO_CONFIGURED_PORT = {
    'mode': STR, 'access_vlan': INT, 'trunk_native_vlan': INT,
    'trunk_allowed_all': BOOL, 'trunk_allowed_vlans': [INT], 'trunk_source': STR,
    'admin_enabled': BOOL, 'port_security_enabled': BOOL, 'port_security_maximum': INT,
    'port_security_violation': STR, 'portfast': BOOL, 'bpduguard': BOOL,
    'dhcp_snooping_trust': BOOL,
}
CISCO_REQUIRED = set(CISCO_SCHEMA)
CISCO_SCHEMA.update(CISCO_EXTENSION)
CISCO_SCHEMA['interfaces']['*']['configured'] = CISCO_CONFIGURED_PORT


def validate_cisco(value):
    _validate(value, CISCO_SCHEMA)
    def keys(obj, expected):
        if set(obj) != set(expected):
            raise ValueError('Incomplete Cisco configuration evidence')
    def require(ok):
        if not ok:
            raise ValueError('Inconsistent Cisco configuration evidence')
    extension = set(value) & set(CISCO_EXTENSION)
    require(set(value) == CISCO_REQUIRED | extension)
    require(not extension or extension == set(CISCO_EXTENSION))
    extended = bool(extension)
    if extended:
        stats = value['parse_stats']
        keys(stats, CISCO_EXTENSION['parse_stats'])
        require(all(type(n) is int and n >= 0 for n in stats.values()))
        require(stats['command_statements'] == stats['recognized_statements'] + stats['unsupported_statements'])
        cm = value['configured_management']
        require(cm.get('configured_stp_mode') in (None, 'pvst','rapid-pvst','mst'))
        require(cm.get('configured_vtp_mode') in (None, 'server','client','transparent','off'))
        if cm.get('default_gateway') is not None:
            require(str(ipaddress.IPv4Address(cm['default_gateway'])) == cm['default_gateway'])
        for vid, svi in value['svis'].items():
            require(vid.isascii() and vid.isdigit() and len(vid) <= 4 and 1 <= int(vid) <= 4094 and str(int(vid)) == vid)
            keys(svi, CISCO_EXTENSION['svis']['*'])
            assignment = svi['ip_assignment']
            require(assignment in (None, 'none', 'static', 'dhcp'))
            require((assignment == 'static') == (svi['ip_address'] is not None))
            if svi['ip_address'] is not None:
                require(str(ipaddress.IPv4Interface(svi['ip_address'])) == svi['ip_address'])
            require(all(isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip for ip in svi['helper_addresses']))
    for section in ('identity', 'management', 'spanning_tree', 'vtp', 'etherchannel', 'dhcp_snooping'):
        keys(value[section], CISCO_SCHEMA[section])
    ident, mgmt = value['identity'], value['management']
    require(all(isinstance(x, str) and x for x in ident.values()))
    require(ident['model'] == 'WS-C2960-24TT-L')
    require(mgmt['startup_state'] in ('clean', 'dirty') and mgmt['ssh_version'] in ('1.99', '2.0'))
    require(type(mgmt['max_vlans']) is int and mgmt['max_vlans'] > 0)
    require(value['spanning_tree']['mode'] in ('pvst', 'rapid-pvst', 'mst'))
    vtp = value['vtp']
    require(vtp['mode'] in ('server', 'client', 'transparent', 'off'))
    require(type(vtp['revision']) is int and vtp['revision'] >= 0)
    require(type(value['etherchannel']['group_count']) is int and value['etherchannel']['group_count'] >= 0)
    vlans, interfaces = value['vlans'], value['interfaces']
    expected = {f'FastEthernet0/{n}' for n in range(1, 25)} | {'GigabitEthernet0/1', 'GigabitEthernet0/2'}
    require(set(interfaces) == expected and '1' in vlans and vtp['vlan_count'] == len(vlans))
    def valid_vid(v):
        return type(v) is int and 1 <= v <= 4094
    def ids(seq):
        require(all(valid_vid(v) for v in seq) and len(set(seq)) == len(seq))
        return set(seq)
    for vid, vlan in vlans.items():
        require(vid.isascii() and vid.isdigit() and len(vid) <= 4 and valid_vid(int(vid)) and str(int(vid)) == vid)
        keys(vlan, CISCO_SCHEMA['vlans']['*'])
        require(vlan['status'] in ('active','act/unsup','suspend','suspended','shutdown','unsup'))
        require(isinstance(vlan['name'], str) and bool(vlan['name']))
        require(vlan['system_reserved'] is (int(vid) in (1,1002,1003,1004,1005)))
        tagged, untagged = vlan['tagged_ports'], vlan['untagged_ports']
        require(set(tagged + untagged) <= expected and len(set(tagged + untagged)) == len(tagged + untagged))
    for p, iface in interfaces.items():
        require(set(iface) == (set(CISCO_SCHEMA['interfaces']['*']) if extended else set(CISCO_SCHEMA['interfaces']['*']) - {'configured'}))
        if extended:
            cfg = iface['configured']
            keys(cfg, CISCO_CONFIGURED_PORT)
            require(cfg['mode'] in (None,'access','trunk','dynamic auto','dynamic desirable'))
            require(cfg['trunk_source'] in (None,'switchport','running-config','operational'))
            require(cfg['port_security_violation'] in (None,'protect','restrict','shutdown'))
            require(cfg['port_security_maximum'] is None or 1 <= cfg['port_security_maximum'] <= 8192)
            require(all(cfg[k] is None or valid_vid(cfg[k]) for k in ('access_vlan','trunk_native_vlan')))
            configured_allowed = ids(cfg['trunk_allowed_vlans'])
            require(cfg['trunk_allowed_all'] is False or not configured_allowed)
        require(iface['l2_mode'] in (None, 'access','trunk'))
        require(type(iface['membership_known']) is bool)
        require(all(iface[k] is None or valid_vid(iface[k]) for k in ('access_vlan','native_vlan','untagged_vlan','status_vlan')))
        tagged, allowed, active, forwarding = (ids(iface[k]) for k in ('tagged_vlans','allowed_vlans','active_vlans','forwarding_vlans'))
        native = iface['untagged_vlan']
        untagged = {native} if native is not None else set()
        require(tagged == {int(v) for v,x in vlans.items() if p in x['tagged_ports']})
        require(untagged == {int(v) for v,x in vlans.items() if p in x['untagged_ports']})
        require(not tagged & untagged)
        require(iface['membership_known'] or not (tagged or untagged))
        if iface['l2_mode'] == 'trunk':
            require(iface['membership_known'] and type(iface['trunk_allowed_all']) is bool and iface['native_vlan'] is not None)
            require(forwarding <= active and (iface['trunk_allowed_all'] and not allowed or not iface['trunk_allowed_all'] and active <= allowed))
            require(active == tagged | untagged and (native is None or native == iface['native_vlan']))
        else:
            require(not (tagged or allowed or active or forwarding) and iface['trunk_allowed_all'] is None)
            if iface['membership_known']:
                require(native is not None and native == iface['access_vlan'] and iface['admin_mode'] == 'static access')
    dhcp = value['dhcp_snooping']
    require(type(dhcp['enabled']) is bool and type(dhcp['option_82']) is bool)
    require(ids(dhcp['operational_vlans']) <= ids(dhcp['vlans']))
    return value


def _validate(value, schema):
    if isinstance(schema, dict):
        if not isinstance(value, dict):
            raise ValueError('Invalid normalized object')
        for k, v in value.items():
            if '*' in schema:
                if not isinstance(k, str) or not re.fullmatch(r'[A-Za-z0-9./_-]{1,80}', k):
                    raise ValueError('Invalid normalized identifier')
                _validate(v, schema['*'])
            elif k in schema:
                _validate(v, schema[k])
            else:
                raise ValueError('Unsupported normalized field')
    elif isinstance(schema, list):
        if not isinstance(value, list):
            raise ValueError('Invalid normalized list')
        for item in value:
            _validate(item, schema[0])
    elif value is not None:
        if type(value) is not schema:
            raise ValueError('Invalid normalized value')
        if schema is STR and (len(value) > 512 or any(ord(c) < 32 for c in value)):
            raise ValueError('Invalid normalized string')


def validate_normalized(value):
    if not isinstance(value, dict):
        raise ValueError('Invalid normalized object')
    pair = (value.get('platform'), value.get('schema_version'))
    if pair == ('cisco_ios', 3):
        return validate_cisco(value)
    if pair not in (('aruba_aoss', 1), ('aruba_aoscx', 2)):
        raise ValueError('Unsupported configuration schema')
    cx = pair[0] == 'aruba_aoscx'
    _validate(value, CX_SCHEMA if cx else SCHEMA)
    if not value.get('vlans') or not value.get('interfaces') or not value.get('identity', {}).get('hostname'):
        raise ValueError('Incomplete normalized configuration')
    for vid in value['vlans']:
        if not vid.isascii() or not vid.isdigit() or not 1 <= int(vid) <= 4094:
            raise ValueError('Invalid VLAN ID')
    if cx:
        interfaces = value['interfaces']
        def valid_port(p):
            return isinstance(p, str) and bool(re.fullmatch(r'[1-9]\d*/[1-9]\d*/[1-9]\d*', p))
        if any(not valid_port(p) for p in interfaces):
            raise ValueError('Invalid AOS-CX physical port')
        for vlan in value['vlans'].values():
            for key in ('tagged_ports', 'untagged_ports'):
                if any(not valid_port(p) or p not in interfaces for p in vlan.get(key, [])):
                    raise ValueError('Invalid AOS-CX VLAN member')
        for section, key in (('dhcp_snooping', 'trusted_ports'), ('arp_protect', 'trusted_ports'),
                             ('loop_protect', 'ports')):
            if any(not valid_port(p) or p not in interfaces for p in value.get(section, {}).get(key, [])):
                raise ValueError('Invalid AOS-CX security port')
        for port, iface in interfaces.items():
            if iface.get('l2_mode') not in (None, 'access', 'trunk'):
                raise ValueError('Invalid AOS-CX port mode')
            vids = iface.get('allowed_vlans', []) + iface.get('tagged_vlans', [])
            vids += [iface[k] for k in ('untagged_vlan', 'native_vlan') if iface.get(k) is not None]
            if any(type(v) is not int or not 1 <= v <= 4094 for v in vids):
                raise ValueError('Invalid AOS-CX interface VLAN')
            tags = {int(vid) for vid, vlan in value['vlans'].items() if port in vlan.get('tagged_ports', [])}
            untagged = {int(vid) for vid, vlan in value['vlans'].items() if port in vlan.get('untagged_ports', [])}
            native = iface.get('untagged_vlan')
            if (tags != set(iface.get('tagged_vlans', [])) or untagged != ({native} if native is not None else set())
                    or tags & untagged or (iface.get('membership_known') is not True and (tags or untagged))):
                raise ValueError('Inconsistent AOS-CX VLAN membership')
    for profile in value.get('device_profiles', {}).values():
        cos = profile.get('cos')
        if cos is not None and not 0 <= cos <= 7:
            raise ValueError('Invalid profile CoS')
    for settings in value.get('port_security', {}).values():
        limit = settings.get('address_limit')
        if limit is not None and limit <= 0:
            raise ValueError('Invalid port security address limit')
    # Strict types above; constrain new enum/numeric fields, never accept arbitrary CLI.
    dhcp = value.get('dhcp_snooping', {})
    loop = value.get('loop_protect', {})
    stp = value.get('spanning_tree', {})
    def enum(obj, key, allowed):
        if obj.get(key) is not None and obj[key] not in allowed:
            raise ValueError('Invalid normalized option')
    def bound(obj, key, low, high):
        if obj.get(key) is not None and not low <= obj[key] <= high:
            raise ValueError('Invalid normalized numeric option')
    enum(dhcp, 'option_82_remote_id', ('mac', 'subnet-ip', 'mgmt-ip'))
    enum(dhcp, 'option_82_untrusted_policy', ('drop', 'keep', 'replace'))
    enum(loop, 'mode', ('port', 'vlan'))
    enum(stp, 'mode', ('mstp', 'rapid-pvst'))
    bound(dhcp, 'rate_limit_pps', 1, 65535)
    bound(loop, 'transmit_interval', 1, 10)
    bound(loop, 'disable_timer', 0, 604800)
    database = dhcp.get('database', {})
    bound(database, 'delay', 15, 86400)
    bound(database, 'timeout', 0, 86400)
    if database.get('file') is not None and not re.fullmatch(r'tftp://[0-9.]+/[A-Za-z0-9._/-]{1,63}', database['file']):
        raise ValueError('Invalid database URL')
    for n in dhcp.get('max_bindings', {}).values():
        if type(n) is not int or not 1 <= n <= 8192:
            raise ValueError('Invalid binding limit')
    for mode in loop.get('receiver_actions', {}).values():
        if mode not in ('send-disable', 'no-disable', 'send-recv-dis', 'recv-disable'):
            raise ValueError('Invalid loop receiver action')
    for state in stp.get('port_settings', {}).values():
        enum(state, 'point_to_point_mac', ('true', 'false', 'auto'))
    for name in value.get('arp_protect', {}).get('validation', []):
        if name not in ('src-mac', 'dest-mac', 'ip'):
            raise ValueError('Invalid ARP validation')
    for settings in value.get('port_security', {}).values():
        enum(settings, 'action', ('none', 'send-alarm', 'send-disable'))
        bound(settings, 'address_limit', 1, 64)
        if any(not isinstance(mac, str) or not re.fullmatch(r'[0-9a-fA-F]{6}-[0-9a-fA-F]{6}', mac)
               for mac in settings.get('mac_addresses', [])):
            raise ValueError('Invalid port security MAC address')
    return value
