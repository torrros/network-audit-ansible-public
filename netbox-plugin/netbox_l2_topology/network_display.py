"""Pure read-only presentation and observed VLAN membership helpers."""
import re


def defaults_supported(doc, model, manufacturer, raw_verified):
    """Only infer documented YA/YB defaults for known 2530 captures."""
    return bool(raw_verified and doc.get('platform') == 'aruba_aoss'
        and manufacturer in ('aruba', 'hpe', 'hp')
        and re.match(r'(?i)^(?:(?:HP|HPE|Aruba|ProCurve)\s+)*2530(?:\b|[-_])', model.strip())
        and re.fullmatch(r'(?:YA|YB)\.16\.(?:10|11)\.\d+', doc.get('identity', {}).get('firmware') or '')
        and doc.get('parse_stats', {}).get('unsupported_statements') == 0)


def effective_port(port, doc, defaults=False, loop_defaults=True):
    """Presentation only: do not modify or synthesize stored configuration fields."""
    iface = doc.get('interfaces', {}).get(port['port'], {})
    eligible = defaults and port['port'].isascii() and port['port'].isdigit()
    def value(explicit, fallback, allowed=True):
        if explicit not in (None, '', '—', 'Not explicit'):
            return {'label': explicit, 'source': 'Explicit'}
        if eligible and allowed:
            return {'label': fallback, 'source': 'Default'}
        return {'label': 'Unknown', 'source': 'Unknown'}
    loop = doc.get('loop_protect', {})
    security = doc.get('port_security')
    admin = value(port['admin']['value'], 'Enabled', 'admin_enabled' in iface)
    if doc.get('platform') == 'cisco_ios' and admin['source'] == 'Explicit' and iface.get('configured', {}).get('admin_enabled') is None:
        admin['source'] = 'Observed'
    return {
        'admin': admin,
        'dhcp': value(port['dhcp'], 'Untrusted', 'dhcp_snooping_trust' in iface and
                      'trusted_ports' in doc.get('dhcp_snooping', {})),
        'loop': value(port.get('loop'), 'Disabled', loop_defaults and 'ports' in loop),
        'security': value(port.get('learn_mode'), 'continuous',
                          isinstance(security, dict) and port['port'] not in security),
    }


def vlan_id(value):
    if not value or not str(value).isascii() or not str(value).isdigit() or len(str(value)) > 4:
        return None
    vid = int(value)
    return vid if 1 <= vid <= 4094 else None


def incomplete(doc):
    # Cisco C2 has explicit partial evidence: do not synthesize a full parser
    # coverage number or assume unseen configured/down trunk membership.
    if doc.get('platform') == 'cisco_ios':
        return True
    return (doc.get('parse_stats', {}).get('unsupported_statements') != 0
            or (doc.get('platform') == 'aruba_aoscx' and any(
                iface.get('membership_known') is not True for iface in doc.get('interfaces', {}).values())))


def membership(doc, port, vid):
    """Compare the two parsed representations. Unknown is never treated as absent."""
    if not doc:
        return 'unknown'
    port = str(port)
    cx = doc.get('platform') == 'aruba_aoscx'
    if cx:
        if not re.fullmatch(r'[1-9]\d*/[1-9]\d*/[1-9]\d*', port):
            return 'unknown'
    elif not port.isascii() or not port.isdigit():
        return 'unknown'
    member = port if cx else int(port)
    iface = doc.get('interfaces', {}).get(port)
    if not isinstance(iface, dict):
        return 'unknown'
    if iface.get('admin_enabled') is False:
        return 'disabled'
    vlan = doc.get('vlans', {}).get(str(vid), {})
    if not isinstance(vlan, dict):
        return 'unknown'
    if cx and iface.get('membership_known') is not True:
        return 'unknown'
    tagged = member in (vlan.get('tagged_ports') or [])
    untagged = member in (vlan.get('untagged_ports') or [])
    if tagged != (vid in (iface.get('tagged_vlans') or [])) or untagged != (iface.get('untagged_vlan') == vid):
        return 'unknown'
    if tagged and untagged:
        return 'unknown'
    if tagged:
        return 'tagged'
    if untagged:
        return 'untagged'
    return 'unknown' if incomplete(doc) else 'not listed'


def link_state(a, b):
    if 'disabled' in (a, b):
        return 'disabled'
    if 'unknown' in (a, b):
        return 'unknown'
    if a == b == 'tagged':
        return 'tagged'
    if a == b == 'untagged':
        return 'untagged'
    if a == b == 'not listed':
        return 'not listed'
    return 'mismatch'


LINK_COLORS = {'tagged': '#27b48f', 'untagged': '#64a9ed', 'mismatch': '#e4ad4b',
               'unknown': '#8796a6', 'not listed': '#52606d', 'disabled': '#e27373'}


def port_panel(ports, mode='vlan'):
    legend = {}
    for port in ports:
        vid = port['untagged']
        if mode == 'admin':
            label = port['admin']['value']
            color = {'Enabled': '#27b48f', 'Disabled': '#e27373'}.get(label, '#586777')
            label = 'Not explicit' if label == '—' else label
        elif mode == 'dhcp':
            label = port['dhcp']
            color = {'Trusted': '#27b48f', 'Untrusted': '#e4ad4b'}.get(label, '#586777')
            label = 'Not explicit' if label == '—' else label
        elif mode == 'loop':
            label = 'Configured' if port.get('loop') == 'Configured' else 'Not explicit'
            color = '#27b48f' if label == 'Configured' else '#586777'
        elif mode == 'security':
            label = port.get('learn_mode') or 'Not explicit'
            color = {'limited-continuous': '#27b48f', 'static': '#64a9ed',
                     'continuous': '#e4ad4b', 'configured': '#9b81df',
                     'port-access': '#9b81df'}.get(label, '#586777')
        elif port.get('membership_known') is False:
            label, color = 'Unknown', '#586777'
        elif type(vid) is int:
            label = f'VLAN {vid}'
            color = f'hsl({(vid * 137) % 360},65%,42%)'
        elif port['tagged']:
            label, color = 'Tagged only', '#147d78'
        else:
            label, color = 'Not listed', '#586777'
        effective = port.get('effective', {}).get(mode)
        if effective:
            label = effective['label']
            if mode == 'admin':
                color = {'Enabled': '#27b48f', 'Disabled': '#e27373'}.get(label, '#586777')
            elif mode == 'dhcp':
                color = {'Trusted': '#27b48f', 'Untrusted': '#586777'}.get(label, '#586777')
            elif mode == 'loop':
                color = '#27b48f' if label == 'Configured' else '#586777'
            elif mode == 'security':
                color = {'limited-continuous': '#27b48f', 'static': '#64a9ed',
                         'continuous': '#586777', 'configured': '#9b81df',
                         'port-access': '#9b81df'}.get(label, '#586777')
        port['panel_source'] = effective['source'] if effective else ''
        legend[label] = color
        port['panel_color'] = color
        port['panel_label'] = label
        if mode == 'vlan':
            port['panel_text'] = ('Unknown' if port.get('membership_known') is False else
                                  (str(vid) if type(vid) is int else '—') + (' · T' if port['tagged'] else ''))
        else:
            port['panel_text'] = label
    return [{'label': label, 'color': color} for label, color in legend.items()]

def observed_switch_state(value):
    return 'enabled' if value is True else 'disabled' if value is False else 'unknown'


def audit_states(doc):
    """Report evidence, not compliance; absent statements are not defaults."""
    dhcp = doc.get('dhcp_snooping', {})
    stp = doc.get('spanning_tree', {})
    loop = doc.get('loop_protect', {})
    ssh = doc.get('management', {}).get('ssh_login')
    ssh_state = {'public-key': 'key_only', 'public-key + password': 'key_password',
                 'password': 'password_only', 'disabled': 'disabled'}.get(ssh, 'unknown')
    return {'dhcp': observed_switch_state(dhcp.get('enabled')),
            'stp': observed_switch_state(stp.get('enabled')),
            'loop': 'listed' if loop.get('ports') else 'unknown',
            'ssh': ssh_state}


AUDIT_LABELS = {
    'dhcp': ('DHCP Snooping', ('enabled', 'disabled', 'unknown')),
    'stp': ('Spanning Tree', ('enabled', 'disabled', 'unknown')),
    'loop': ('Loop Protect', ('listed', 'unknown')),
    'ssh': ('SSH login setting', ('key_only', 'key_password', 'password_only', 'disabled', 'unknown')),
}
STATE_LABELS = {'enabled': 'Enabled', 'disabled': 'Disabled', 'unknown': 'Unknown',
                'listed': 'Ports listed', 'key_only': 'Public key', 'key_password': 'Key + password',
                'password_only': 'Password'}


def configuration_coverage(inventory, documents):
    """One latest observed document per visible device; missing is separate.

    inventory: iterable of (device_id, platform label, collection eligible).
    documents: mapping of device ID to its newest normalized snapshot.
    """
    groups = {}
    for pk, platform, eligible in inventory:
        group = groups.setdefault(platform, dict(platform=platform, total=0, eligible=0,
                                                   collected=0, eligible_collected=0, gaps=0))
        group['total'] += 1
        group['eligible'] += int(bool(eligible))
        if pk in documents:
            group['collected'] += 1
            group['eligible_collected'] += int(bool(eligible))
            group['gaps'] += int(incomplete(documents[pk]))
    rows = sorted(groups.values(), key=lambda row: row['platform'].casefold())
    for row in rows:
        row['missing'] = row['total'] - row['collected']
        row['eligible_missing'] = row['eligible'] - row['eligible_collected']
        row['percent'] = round(100 * row['collected'] / row['total'], 1)
    counts = {k: sum(row[k] for row in rows) for k in
              ('total', 'eligible', 'collected', 'missing', 'eligible_missing', 'gaps')}
    return rows, counts


def audit_distribution(documents):
    counts = {k: dict.fromkeys(states, 0) for k, (_, states) in AUDIT_LABELS.items()}
    for doc in documents:
        for key, state in audit_states(doc).items():
            counts[key][state] += 1
    return [{'name': label, 'states': [
        {'label': STATE_LABELS[state], 'count': counts[key][state]} for state in states]}
        for key, (label, states) in AUDIT_LABELS.items()]
