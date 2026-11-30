"""AOS-CX live evidence and expected VLAN state. No device I/O."""
from copy import deepcopy
import re
from .execution import require
from .approval import digest
from .validation import membership_errors, snapshot_errors, cx_port
from .precheck import raw_hash


def startup_clean(text):
    return isinstance(text, str) and text.strip() == 'No difference in configs.'


def capacity(text):
    """Read the observed AOS-CX capacity-status table, not the limit-only table."""
    require(isinstance(text, str), 'unknown-output')
    headers = re.findall(r'(?mi)^[ \t]*Capacities Status Name[ \t]+Value[ \t]+Maximum[ \t\r]*$', text)
    matches = re.findall(r'(?mi)^[ \t]*Number of VLANs currently configured[ \t]+(\d+)[ \t]+(\d+)[ \t\r]*$', text)
    require(len(headers) == 1 and len(matches) == 1, 'unknown-output')
    require(not re.search(r'(?mi)^[ \t]*(?:Invalid input|Incomplete command|Ambiguous command|-- MORE --)', text),
            'unknown-output')
    used, maximum = map(int, matches[0])
    require(1 <= used <= maximum <= 4094, 'unknown-output')
    return used, maximum


def interface_members(text):
    members = set()
    for item in re.split(r'[, \t]+', text.strip()):
        if not item:
            continue
        if cx_port(item):
            values = [item]
        else:
            m = re.fullmatch(r'(1/1/)([1-9]\d?)-(?:1/1/)?([1-9]\d?)', item)
            require(m is not None and int(m[2]) <= int(m[3]), 'unknown-output')
            values = [m[1]+str(i) for i in range(int(m[2]), int(m[3])+1)]
        require(not members.intersection(values), 'unknown-output')
        members.update(values)
    return members


def vlan_table(text):
    require(all(k in text for k in ('VLAN', 'Name', 'Status', 'Reason', 'Type', 'Interfaces')), 'unknown-output')
    rows = {}
    for line in text.splitlines():
        if not re.match(r'^\s*\d+\s', line):
            continue
        m = re.fullmatch(r'\s*(\d+)\s+(.+?)\s+(up|down)\s+\S+\s+(static|default)\s*(.*?)\s*', line)
        require(m is not None, 'unknown-output')
        vid = int(m[1])
        require(1 <= vid <= 4094 and vid not in rows, 'unknown-output')
        rows[vid] = (m[2], interface_members(m[5]))
    require(bool(rows), 'unknown-output')
    return rows


def port_table(text):
    require(all(k in text for k in ('Port', 'Native', 'Mode', 'Enabled', 'Status')), 'unknown-output')
    rows = {}
    for line in text.splitlines():
        if not re.match(r'^\s*\d+/\d+/\d+\s', line):
            continue
        m = re.match(r'^\s*(\d+/\d+/\d+)\s+(\d+|--)\s+(access|trunk)\s+\S+\s+(yes|no)\s+(up|down)(?:\s|$)', line, re.I)
        require(m is not None and cx_port(m[1]) and m[1] not in rows, 'unknown-output')
        rows[m[1]] = {'native': int(m[2]) if m[2].isdigit() else None, 'mode': m[3].lower(),
                      'enabled': m[4].lower() == 'yes', 'up': m[5].lower() == 'up'}
    require(bool(rows), 'unknown-output')
    return rows


def operational(doc, output, *, required_ports=(), selected_ports=()):
    vlans = vlan_table(output['show vlan'])
    require(set(vlans) == {int(v) for v in doc['vlans']}, 'vlan-table-mismatch')
    for key, info in doc['vlans'].items():
        name, members = vlans[int(key)]
        require((not info.get('name') or name == info['name']) and
                members == set(info['tagged_ports']) | set(info['untagged_ports']), 'vlan-table-mismatch')
    ports = port_table(output['show interface brief'])
    require(set(doc['interfaces']) == set(ports), 'unknown-output')
    for p, iface in doc['interfaces'].items():
        state = ports[p]
        native = iface.get('native_vlan') if iface.get('l2_mode') == 'trunk' else iface.get('untagged_vlan')
        require(state['native'] == native and state['mode'] == iface.get('l2_mode')
                and state['enabled'] == iface.get('admin_enabled'), 'port-state')
    require(all(ports.get(p, {}).get('enabled') and ports[p]['up'] for p in required_ports), 'port-state')
    require(all(ports.get(p, {}).get('enabled') for p in selected_ports), 'port-state')
    return ports


def live_device(row, doc, raw, output, *, required_ports=(), access_ports=(), tagged_ports=(), vid, rollback=False):
    require(raw_hash(raw) == row['source_hash'], 'config-changed')
    snap = {'normalized': doc, 'platform': 'aruba_aoscx', 'parser_schema': 2,
            'source_hash': row['source_hash'], 'raw_available': True}
    require(not snapshot_errors(row['inventory'], snap, preview=True), 'identity-mismatch')
    require(startup_clean(output['checkpoint diff startup-config running-config']), 'startup-dirty')
    used, maximum = capacity(output['show capacities-status vlan-count'])
    require(used == len(doc['vlans']), 'vlan-table-mismatch')
    if rollback:
        if row['commands']:
            require(str(vid) in doc['vlans'], 'vlan-table-mismatch')
    elif any(c['action'] == 'create_vlan' for c in row['changes']):
        require(str(vid) not in doc['vlans'] and used < maximum, 'vlan-capacity')
    ports = operational(doc, output, required_ports=required_ports,
                        selected_ports=[*access_ports, *tagged_ports])
    return [p for p in access_ports if ports[p]['up']]


def expected_document(before, row, vid):
    """Compute the entire expected normalized state independently of after-state."""
    exp = deepcopy(before)
    key = str(vid)
    for c in row['changes']:
        action = c['action']
        if action == 'create_vlan':
            require(key not in exp['vlans'] and c['after']['vid'] == vid, 'verify-failed')
            exp['vlans'][key] = dict(name=c['after']['name'], tagged_ports=[], untagged_ports=[],
                                     ip_address=None, helper_addresses=[], ip_assignment=None)
            continue
        p = c['port']
        iface = exp['interfaces'][p]
        require({'untagged': iface['untagged_vlan'], 'tagged': sorted(iface['tagged_vlans'])}
                == c['before'], 'verify-failed')
        if action == 'move_untagged':
            require(iface['l2_mode'] == 'access', 'verify-failed')
            exp['vlans'][str(iface['untagged_vlan'])]['untagged_ports'].remove(p)
            exp['vlans'][key]['untagged_ports'].append(p)
        elif action in ('add_tagged', 'implicit_tagged'):
            require(iface['l2_mode'] == 'trunk', 'verify-failed')
            exp['vlans'][key]['tagged_ports'].append(p)
            if action == 'add_tagged':
                require(iface['trunk_allowed_all'] is False and iface['allowed_vlans'] == c['allowed_before'],
                        'verify-failed')
                iface['allowed_vlans'] = sorted(iface['allowed_vlans'] + [vid])
            else:
                require(iface['trunk_allowed_all'] is True or vid in iface['allowed_vlans'], 'verify-failed')
        else:
            require(False, 'verify-failed')
        iface['tagged_vlans'] = c['after']['tagged']
        iface['untagged_vlan'] = c['after']['untagged']
    require(not membership_errors(exp, allow_cx=True), 'verify-failed')
    return exp


def comparable(doc):
    result = deepcopy(doc)
    result.pop('parse_stats', None)
    for v in result['vlans'].values():
        for k in ('tagged_ports', 'untagged_ports'):
            v[k] = sorted(v[k])
    return result


def verify_membership(before, after, row, vid):
    require(after.get('parse_stats', {}).get('unsupported_statements') == 0
            and not membership_errors(after, allow_cx=True), 'postparse-unsupported')
    require(comparable(expected_document(before, row, vid)) == comparable(after), 'unexpected-change')
    return True


def _vids(expression):
    result = set()
    for token in expression.split(','):
        require(re.fullmatch(r'\d+(?:-\d+)?', token) is not None, 'unknown-output')
        low, *rest = map(int, token.split('-'))
        high = rest[-1] if rest else low
        require(1 <= low <= high <= 4094, 'unknown-output')
        result.update(range(low, high + 1))
    return sorted(result)


def _raw_state(raw):
    """Expand compact VLAN declarations; retain every unrelated CLI line.

    Ignore only empty lines and bare ! separators. Preserve all other text
    (including secrets) in memory, never in diagnostic output.
    """
    require(isinstance(raw, str) and raw.lstrip().startswith('Current configuration:'), 'unknown-output')
    vlans, other = {}, []
    context, active = None, []
    for raw_line in raw.splitlines():
        line = raw_line.rstrip()
        if not line.strip() or line.strip() == '!':
            continue
        if not line[0].isspace():
            active = []
            context = line
            m = re.fullmatch(r'vlan (\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*)', line)
            if m:
                active = _vids(m[1])
                for vid in active:
                    require(vid not in vlans, 'unknown-output')
                    vlans[vid] = []
                continue
        if active and line[0].isspace():
            child = line.strip()
            name = re.fullmatch(r'name "?([A-Za-z0-9][A-Za-z0-9_.-]{0,31})"?', child)
            if name:
                child = 'name ' + name[1]
            for vid in active:
                vlans[vid].append(child)
            continue
        if context and context.startswith('interface ') and cx_port(context[10:]) and line[0].isspace():
            m = re.fullmatch(r'(\s+)vlan trunk allowed (\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*)', line)
            if m:
                line = m[1] + 'vlan trunk allowed ' + ','.join(map(str, _vids(m[2])))
        other.append((context, line))
    return vlans, other


def verify_raw_delta(before_raw, after_raw, row, vid):
    """Allow only approved VLAN declarations and port membership edits."""
    vlans, other = _raw_state(before_raw)
    for change in row['changes']:
        action = change['action']
        if action == 'create_vlan':
            require(vid not in vlans and change['after']['vid'] == vid, 'unexpected-raw-change')
            vlans[vid] = ['name ' + change['after']['name']]
            continue
        if action == 'implicit_tagged':
            continue
        port = change['port']
        require(cx_port(port), 'unexpected-raw-change')
        if action == 'move_untagged':
            old = 'vlan access ' + str(change['before']['untagged'])
            new = 'vlan access ' + str(vid)
        elif action == 'add_tagged':
            allowed = change['allowed_before']
            old = 'vlan trunk allowed ' + ','.join(map(str, sorted(allowed)))
            new = 'vlan trunk allowed ' + ','.join(map(str, sorted(allowed + [vid])))
        else:
            require(False, 'unexpected-raw-change')
        matches = [i for i, (context, line) in enumerate(other)
                   if context == 'interface ' + port and line[0].isspace() and line.strip() == old]
        require(len(matches) == 1, 'unexpected-raw-change')
        i = matches[0]
        context, line = other[i]
        other[i] = (context, line[:len(line)-len(line.lstrip())] + new)
    require((vlans, other) == _raw_state(after_raw), 'unexpected-raw-change')
    return True


def validate_forward_row(row):
    """Regenerate commands before the staged adapter can issue a write."""
    from .aoscx import commands
    changes = row['changes']
    vids = set()
    name = None
    for c in changes:
        action = c['action']
        if action == 'create_vlan':
            vids.add(c['after']['vid'])
            name = c['after']['name']
        elif action == 'move_untagged':
            vids.add(c['after']['untagged'])
        elif action in ('add_tagged', 'implicit_tagged'):
            added = set(c['after']['tagged']) - set(c['before']['tagged'])
            require(len(added) == 1, 'config-changed')
            vids.update(added)
        else:
            require(False, 'unknown-output')
    require(len(vids) == 1, 'config-changed')
    forward, inverse = commands(next(iter(vids)), name, changes)
    require((inverse if row.get('cx_rollback') else forward) == row['commands']
            and inverse == row['rollback_commands'] and forward, 'config-changed')
    return next(iter(vids))


def command_blocks(row):
    """Split the regenerated forward plan into independent CLI contexts."""
    validate_forward_row(row)
    blocks = []
    current = []
    for line in row['commands']:
        if not current and row.get('cx_rollback') and re.fullmatch(r'no vlan [1-9]\d{0,3}', line):
            blocks.append([line])
            continue
        current.append(line)
        if line == 'exit':
            require(len(current) == 3 and
                    (re.fullmatch(r'vlan [1-9]\d{0,3}', current[0])
                     or re.fullmatch(r'interface 1/1/[1-9]\d?', current[0])),
                    'config-changed')
            require(len(set(current)) == len(current), 'config-changed')
            blocks.append(current)
            current = []
    require(not current and bool(blocks) and
            [line for block in blocks for line in block] == row['commands'], 'config-changed')
    return blocks


def restoration_target(raw, doc):
    require(doc.get('platform') == 'aruba_aoscx'
            and not membership_errors(doc, allow_cx=True)
            and doc.get('parse_stats', {}).get('unsupported_statements') == 0,
            'postparse-unsupported')
    return {'normalized': doc, 'cx_raw_digest': digest(_raw_state(raw))}


def verify_restored(raw, doc, target):
    require(doc.get('platform') == 'aruba_aoscx'
            and not membership_errors(doc, allow_cx=True)
            and doc.get('parse_stats', {}).get('unsupported_statements') == 0,
            'postparse-unsupported')
    require(comparable(doc) == comparable(target['normalized']), 'unexpected-change')
    require(digest(_raw_state(raw)) == target.get('cx_raw_digest'), 'unexpected-raw-change')
    return True
