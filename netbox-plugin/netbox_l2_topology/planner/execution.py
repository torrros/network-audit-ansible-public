"""Pure live checks and verification for Aruba 2530; no I/O or credentials."""
from copy import deepcopy
import re
from .approval import digest
from .aruba import commands
from .validation import membership_errors, physical_port, snapshot_errors
from .precheck import raw_hash

CLEAN = 'Running configuration is the same as the startup configuration.'
CLEAN_MESSAGES = frozenset((CLEAN, 'The running configuration matches the saved configuration.'))


def startup_clean(text):
    """Only explicitly recognized positive responses authorize saving."""
    return isinstance(text, str) and text.strip() in CLEAN_MESSAGES


class Blocked(ValueError):
    """Fixed, non-secret reason code."""


def require(ok, code):
    if not ok:
        raise Blocked(code)


def cx_row(row):
    return row.get('inventory', {}).get('platform') == 'aruba-aos-cx'


def execution_mode_allowed(plan, mode, *, rollback=False, allow_cx_live=False):
    if mode not in ('check', 'live') or plan.get('preview_only'):
        return False
    has_cx = any(cx_row(row) for row in plan['devices'])
    if bool(plan.get('cx_route')) != has_cx:
        return False
    if has_cx:
        # Existing explicit lists referencing an absent VLAN need a separate
        # restoration strategy; deletion can alter those lists.
        risky = any(c.get('action') == 'implicit_tagged' and c.get('implicit_policy') != 'all'
                    for row in plan['devices'] if cx_row(row) for c in row['changes'])
        return (mode == 'check' and not rollback) or (allow_cx_live and not risky)
    return True


def validate_payload(payload, expected_digest, *, allow_cx_check=False):
    require(digest(payload) == expected_digest, 'config-changed')
    plan = payload['plan']
    require(payload['record_version'] == 1 and plan['status'] == 'preview', 'unknown-output')
    has_cx = any(cx_row(row) for row in plan['devices'])
    require(not plan.get('preview_only') and bool(plan.get('cx_route')) == has_cx, 'unknown-output')
    require(not has_cx or allow_cx_check, 'unknown-output')
    ids = [row['id'] for row in plan['devices']]
    require(bool(ids) and len(ids) == len(set(ids)), 'identity-mismatch')
    require(any(row['commands'] for row in plan['devices']), 'unknown-output')
    for row in plan['devices']:
        generator = commands
        if cx_row(row):
            from .aoscx import commands as generator
        forward, reverse = generator(plan['vlan'], plan['vlan_name'], row['changes'])
        require(forward == row['commands'] and reverse == row['rollback_commands'], 'config-changed')
    return plan


def rollback_plan(payload, expected_digest, post_hashes, *, allow_cx=False):
    """Derive inverse commands only from the immutable validated forward plan."""
    plan = deepcopy(validate_payload(payload, expected_digest, allow_cx_check=allow_cx))
    require(execution_mode_allowed(plan, 'check', rollback=True, allow_cx_live=allow_cx), 'unknown-output')
    ids = {str(row['id']) for row in plan['devices']}
    require(isinstance(post_hashes, dict) and set(post_hashes) == ids, 'config-changed')
    for row in plan['devices']:
        value = post_hashes[str(row['id'])]
        require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value),
                'config-changed')
        row['source_hash'] = value
        row['commands'] = row['rollback_commands']
        if cx_row(row):
            row['cx_rollback'] = True
    plan['devices'].reverse()
    return plan


def restoration_target(raw, doc):
    if doc.get('platform') == 'aruba_aoscx':
        from .cx_execution import restoration_target as target
        return target(raw, doc)
    require(not membership_errors(doc)
            and doc.get('parse_stats', {}).get('unsupported_statements') == 0,
            'postparse-unsupported')
    return {'normalized': doc, 'outside_digest': digest(outside_vlan(raw))}


def verify_restored(raw, doc, target):
    """Restore the whole normalized before-state, not just the selected VLAN."""
    if doc.get('platform') == 'aruba_aoscx':
        from .cx_execution import verify_restored as verify
        return verify(raw, doc, target)
    require(not membership_errors(doc)
            and doc.get('parse_stats', {}).get('unsupported_statements') == 0,
            'postparse-unsupported')
    require(digest(outside_vlan(raw)) == target['outside_digest'], 'unexpected-raw-change')

    def comparable(value):
        value = deepcopy(value)
        value.pop('parse_stats', None)
        for vlan in value['vlans'].values():
            for key in ('tagged_ports', 'untagged_ports'):
                vlan[key] = sorted(vlan[key])
        for iface in value['interfaces'].values():
            iface['tagged_vlans'] = sorted(iface['tagged_vlans'])
        # Unlike forward Apply, rollback must restore the original STP VLAN list.
        if 'disabled_vlans' in value.get('spanning_tree', {}):
            value['spanning_tree']['disabled_vlans'] = sorted(value['spanning_tree']['disabled_vlans'])
        return value

    require(comparable(doc) == comparable(target['normalized']), 'unexpected-change')
    return True


def vlan_table(text):
    match = re.findall(r'(?im)^\s*Maximum VLANs to support\s*:\s*(\d+)\s*$', text)
    require(len(match) == 1 and 'VLAN ID' in text and 'Status' in text, 'unknown-output')
    result = {}
    for line in text.splitlines():
        m = re.match(r'^\s*(\d+)\s+(.+?)\s*\|\s*(Port-based|Protocol|Dynamic)\b', line, re.I)
        if not m:
            # Older 2530 display: "802.1Q VLAN ID Name Status" with Static rows.
            m = re.match(r'^\s*(\d+)\s+(.+?)\s+(Static|Dynamic)\s*$', line, re.I)
        if not m:
            require(not re.match(r'^\s*\d+\s+', line), 'unknown-output')
            continue
        vid, name, status = int(m[1]), m[2].strip(), m[3].lower()
        require(1 <= vid <= 4094 and vid not in result, 'unknown-output')
        result[vid] = (name, status)
    cap = int(match[0])
    require(bool(result) and len(result) <= cap <= 4094, 'unknown-output')
    return cap, result


def port_table(text):
    require('Port Status' in text and 'Enabled' in text and 'Status' in text, 'unknown-output')
    rows = {}
    for line in text.splitlines():
        m = re.match(r'^\s*(\d+)\*?\s+[^|]*\|\s*(Yes|No)\s+(Yes|No)\s+(Up|Down)\b', line, re.I)
        if not m:
            require(not re.match(r'^\s*\d+\*?\s+', line), 'unknown-output')
            continue
        require(m[1] not in rows, 'unknown-output')
        rows[m[1]] = (m[3].lower() == 'yes', m[4].lower() == 'up')
    require(bool(rows), 'unknown-output')
    return rows


def live_device(row, doc, raw, output, *, required_ports, access_ports, vid, tagged_ports=(), rollback=False):
    require(raw_hash(raw) == row['source_hash'], 'config-changed')
    snap = {'normalized': doc, 'platform': 'aruba_aoss', 'parser_schema': 1,
            'source_hash': row['source_hash'], 'raw_available': True}
    require(not snapshot_errors(row['inventory'], snap), 'identity-mismatch')
    require(startup_clean(output['show config status']), 'startup-dirty')
    cap, vlans = vlan_table(output['show vlans'])
    require(set(vlans) == {int(v) for v in doc['vlans']}, 'vlan-table-mismatch')
    for key, info in doc['vlans'].items():
        require(vlans[int(key)][0] == info['name'] and vlans[int(key)][1] != 'dynamic', 'vlan-table-mismatch')
    if rollback:
        if row['commands']:
            require(vid in vlans, 'vlan-table-mismatch')
    elif any(c['action'] == 'create_vlan' for c in row['changes']):
        require(vid not in vlans and len(vlans) < cap, 'vlan-capacity')
    ports = port_table(output['show interfaces brief'])
    require(set(doc['interfaces']) <= set(ports), 'unknown-output')
    require(all(ports.get(p) == (True, True) for p in required_ports), 'port-state')
    require(all(ports.get(p, (False, False))[0] for p in [*access_ports, *tagged_ports]), 'port-state')
    return [p for p in access_ports if ports[p][1]]


def verify_membership(before, after, row, vid):
    """Verify every port and VLAN, not merely the requested ones."""
    require(not membership_errors(after), 'verify-failed')
    require(after.get('parse_stats', {}).get('unsupported_statements') == 0, 'verify-failed')
    exp = deepcopy(before)
    key = str(vid)
    for c in row['changes']:
        if c['action'] == 'create_vlan':
            require(key not in exp['vlans'], 'verify-failed')
            observed = after['vlans'].get(key)
            require(isinstance(observed, dict) and observed.get('name') == c['after']['name']
                    and observed.get('ip_address') is None and observed.get('ip_assignment') in (None, 'none')
                    and not observed.get('helper_addresses'), 'verify-failed')
            exp['vlans'][key] = dict(observed, tagged_ports=[], untagged_ports=[])
            continue
        port = c['port']
        iface = exp['interfaces'][port]
        require({'untagged': iface['untagged_vlan'], 'tagged': sorted(iface['tagged_vlans'])} == c['before'], 'verify-failed')
        if c['action'] == 'move_untagged':
            exp['vlans'][str(iface['untagged_vlan'])]['untagged_ports'].remove(int(port))
            exp['vlans'][key]['untagged_ports'].append(int(port))
        elif c['action'] == 'add_tagged':
            exp['vlans'][key]['tagged_ports'].append(int(port))
        else:
            raise Blocked('verify-failed')
        iface['untagged_vlan'] = c['after']['untagged']
        iface['tagged_vlans'] = c['after']['tagged']
    for doc in (exp,):
        for v in doc['vlans'].values():
            for field in ('tagged_ports', 'untagged_ports'):
                v[field] = sorted(v[field])
    actual = deepcopy(after)
    for v in actual['vlans'].values():
        for field in ('tagged_ports', 'untagged_ports'):
            v[field] = sorted(v[field])
    for doc in (exp, actual):
        doc.pop('parse_stats', None)
        # VLAN-level STP disable lists are observed state, not a VLAN Apply invariant.
        doc.get('spanning_tree', {}).pop('disabled_vlans', None)
    require(exp == actual, 'unexpected-change')
    return True


def verify_outside_vlan(before_raw, after_raw, before, after):
    """Ignore only the per-VLAN STP disabled list; preserve all other checks."""
    require(after.get('parse_stats', {}).get('unsupported_statements') == 0,
            'postparse-unsupported')
    def global_stp(doc):
        return {k: v for k, v in doc.get('spanning_tree', {}).items()
                if k != 'disabled_vlans'}
    require(global_stp(before) == global_stp(after), 'unexpected-stp-change')
    require(outside_vlan(before_raw) == outside_vlan(after_raw),
            'unexpected-raw-change')


def outside_vlan(raw):
    """Preserve non-VLAN CLI except the exact supported STP VLAN disable syntax."""
    result, inside = [], False
    for line in raw.splitlines():
        stripped = line.strip()
        if not inside and re.fullmatch(r'vlan [1-9]\d{0,3}', stripped):
            inside = True
            continue
        if inside:
            if stripped == 'exit':
                inside = False
            continue
        if stripped:
            result.append(stripped)
    require(not inside, 'verify-failed')
    # Accept the same one-, two- or three-line layout as the controller parser.
    # Do not remove global STP commands, other STP parameters or malformed syntax.
    joined = '\n'.join(result)
    pattern = (r'(?m)^spanning-tree vlan(?:[ \t]+|\n)'
               r'\d+(?:-\d+)?(?:[, ]+\d+(?:-\d+)?)*'
               r'(?:[ \t]+|\n)disable$')
    return [line for line in re.sub(pattern, '', joined).splitlines() if line]


def completion_allowed(plan, events, mode):
    ids = {row['id'] for row in plan['devices']}
    writes = {row['id'] for row in plan['devices'] if row['commands']}
    done = lambda code: {e['device'] for e in events if e['code'] == code}
    if (done('preflight-ok') != ids or done('check-mode-ok') != writes
            or not any(e['code'] == 'neighbors-ok' and e.get('stage') == 'preflight' for e in events)):
        return False
    return mode == 'check' or (done('apply-ok') == writes and done('verify-ok') == ids
                               and done('save-ok') == writes and done('sync-ok') == ids
                               and {e['device'] for e in events if e['code'] == 'verify-ok' and e.get('stage') == 'verifying'} == ids
                               and any(e['code'] == 'neighbors-ok' and e.get('stage') == 'verifying' for e in events))


SAVE_BATCH_SIZE = 4


def progress_allowed(plan, events, code, device, stage, *, parallel_save=False):
    ids = [row['id'] for row in plan['devices']]
    writes = [row['id'] for row in plan['devices'] if row['commands']]
    done = lambda c: [e['device'] for e in events if e['code'] == c]
    contains = lambda c, d: d in done(c)
    stage_done = lambda c, s: {e['device'] for e in events if e['code'] == c and e.get('stage') == s}
    if len(events) >= 4000:
        return False
    if code == 'preflight-ok':
        return stage == 'preflight' and device in ids and not contains(code, device)
    if code == 'neighbors-ok':
        return (device is None and stage in ('preflight', 'verifying')
                and None not in stage_done(code, stage)
                and (set(done('preflight-ok')) == set(ids) if stage == 'preflight'
                     else stage_done('verify-ok', 'verifying') == set(ids)))
    if code == 'check-mode-ok':
        return (stage == 'preflight' and device in writes and set(done('preflight-ok')) == set(ids)
                and None in stage_done('neighbors-ok', 'preflight') and not contains(code, device))
    if code == 'apply-start':
        return (stage == 'applying' and device in writes and set(done('preflight-ok')) == set(ids)
                and set(done('check-mode-ok')) == set(writes)
                and None in stage_done('neighbors-ok', 'preflight')
                and done('apply-start') == writes[:writes.index(device)]
                and all(contains('verify-ok', d) for d in ids[:ids.index(device)]))
    if code == 'apply-ok':
        return stage == 'applying' and contains('apply-start', device) and not contains(code, device)
    if code == 'verify-ok':
        return (stage in ('applying', 'verifying') and device in ids
                and device not in stage_done(code, stage)
                and (device not in writes or contains('apply-ok', device))
                and (stage != 'verifying' or set(done('apply-ok')) == set(writes)))
    if code == 'save-start':
        if device not in writes:
            return False
        index = writes.index(device)
        boundary = (index // SAVE_BATCH_SIZE) * SAVE_BATCH_SIZE if parallel_save else index
        return (stage == 'saving' and stage_done('verify-ok', 'verifying') == set(ids)
                and None in stage_done('neighbors-ok', 'verifying')
                and set(done('apply-ok')) == set(writes)
                and done('save-start') == writes[:index]
                and all(contains('save-ok', d) for d in writes[:boundary]))
    if code == 'save-ok':
        return stage == 'saving' and contains('save-start', device) and not contains(code, device)
    if code == 'sync-ok':
        return stage == 'syncing' and device in ids and set(done('save-ok')) == set(writes) and not contains(code, device)
    return True  # warning/failure codes are not authorizations
