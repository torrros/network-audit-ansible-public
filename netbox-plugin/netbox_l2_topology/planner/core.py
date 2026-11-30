"""Pure read-only planning. No execution, DB writes, or desired-state mutation."""
from collections import defaultdict
from datetime import datetime, timezone
from .validation import valid_vid, doc_port, preview_port, port_key, snapshot_errors, protected_vlans
from .graph import Topology
from .aruba import safe_name, commands
from .aoscx import commands as cx_commands, safe_name as cx_safe_name


def candidates(devices, snapshots, topology, vid, target):
    if not valid_vid(vid) or target not in devices:
        raise ValueError('Invalid VLAN or destination')
    result = []
    for source, snap in snapshots.items():
        if source not in devices:
            continue
        vlan = snap.get('normalized', {}).get('vlans', {}).get(str(vid))
        if not isinstance(vlan, dict):
            continue
        paths, truncated = topology.shortest_paths(source, target)
        if not paths:
            result.append({'source': source, 'name': devices[source]['name'], 'vlan_name': vlan.get('name'),
                           'has_members': bool(vlan.get('tagged_ports') or vlan.get('untagged_ports')),
                           'path': None, 'devices': [], 'hops': [], 'blocked_devices': [],
                           'route_status': 'no_approved_path', 'more_equal_paths': False})
        for path in paths:
            nodes, hops = topology.route(source, target, path)
            blocked = [devices[d]['name'] for d in nodes if snapshot_errors(devices[d], snapshots.get(d), preview=True)]
            result.append({'source': source, 'name': devices[source]['name'], 'vlan_name': vlan.get('name'),
                           'has_members': bool(vlan.get('tagged_ports') or vlan.get('untagged_ports')),
                           'path': path, 'devices': [devices[d]['name'] for d in nodes],
                           'hops': hops, 'blocked_devices': blocked, 'more_equal_paths': truncated,
                           'route_status': 'blocked_snapshot' if blocked else 'local_only' if source == target else 'candidate'})
    return sorted(result, key=lambda r: (r['path'] is None, bool(r['blocked_devices']), not r['has_members'],
                                         len(r['path'] or []),
                                         sum(h['direction'] == 'child_to_parent' for h in r['hops']),
                                         sum(h['direction'] == 'undetermined' for h in r['hops']),
                                         r['name'], r['path'] or []))


def access_block_reason(doc, topology, device_id, port, protected):
    """Shared preview and port-selector guard, not a proof of an unused port."""
    iface = doc.get('interfaces', {}).get(port)
    if not doc_port(doc, port) or not isinstance(iface, dict):
        return 'Unsupported or unobserved physical port'
    if 'admin_enabled' not in iface or iface['admin_enabled'] is False:
        return 'Port disabled or admin state unavailable in parser'
    if doc.get('platform') == 'aruba_aoscx' and (iface.get('membership_known') is not True
            or iface.get('l2_mode') != 'access' or iface.get('admin_enabled') is not True):
        return 'CX access mode, membership or admin state not confirmed'
    if ((device_id, port) in topology.occupied or iface.get('tagged_vlans')
            or iface.get('dhcp_snooping_trust') is True or iface.get('arp_protect_trust') is True
            or (port if doc.get('platform') == 'aruba_aoscx' else int(port)) in doc.get('dhcp_snooping', {}).get('trusted_ports', [])
            or (port if doc.get('platform') == 'aruba_aoscx' else int(port)) in doc.get('arp_protect', {}).get('trusted_ports', [])):
        return 'Known link, tagged or trusted port'
    if iface.get('untagged_vlan') is None or iface.get('untagged_vlan') in protected:
        return 'Old untagged VLAN unknown or protected'
    return ''


def tagged_block_reason(doc, port, vid):
    """Additive membership only; never convert the native VLAN or touch a disabled port."""
    iface = doc.get('interfaces', {}).get(port)
    if not doc_port(doc, port) or not isinstance(iface, dict):
        return 'Unsupported or unobserved physical port'
    if 'admin_enabled' not in iface or iface['admin_enabled'] is False:
        return 'Port disabled or admin state unavailable in parser'
    if doc.get('platform') == 'aruba_aoscx' and (iface.get('membership_known') is not True
            or iface.get('l2_mode') != 'trunk' or iface.get('admin_enabled') is not True):
        return 'CX trunk mode, membership or admin state not confirmed'
    if iface.get('untagged_vlan') == vid:
        return 'Target VLAN already untagged; mode conversion blocked'
    if iface.get('untagged_vlan') is None and not iface.get('tagged_vlans'):
        return 'Port has no observed membership'
    return ''


def selection_inputs(*, vid, target, source, path, ports, new_source, name, tagged_ports=()):
    """Translate an explicit map selection to canonical planner arguments."""
    local = source is not None and source == target
    inputs = dict(vid=vid, target=target, ports=sorted(ports),
                  source=None if local else source, path=path,
                  local=local, new_source=bool(new_source and not local), name=name)
    # Preserve the exact record shape of legacy access-only plans.
    if tagged_ports:
        inputs['tagged_ports'] = sorted(tagged_ports)
    return inputs


def plan(devices, snapshots, topology, *, vid, target, ports, source=None, path=None,
         name=None, new_source=False, local=False, now=None, tagged_ports=()):
    """Generate a complete preview or a blocked result with no CLI commands."""
    if topology.allow_off:
        raise ValueError('Potential topology cannot generate configuration plans')
    if not valid_vid(vid) or target not in devices:
        raise ValueError('Invalid VLAN or destination')
    if not isinstance(ports, (list, tuple)) or not isinstance(tagged_ports, (list, tuple)):
        raise ValueError('Invalid port selection')
    selected = [*ports, *tagged_ports]
    if (not selected or len(selected) > 256 or any(not preview_port(p) for p in selected)
            or len(set(selected)) != len(selected)):
        raise ValueError('Select unique physical ports; Tagged and Untagged must not overlap')
    if tagged_ports and not local:
        raise ValueError('Manual tagged ports are only allowed in local mode')
    if local:
        if source is not None or path or new_source:
            raise ValueError('Local plan cannot specify a path/source')
        source, path = target, []
    if source not in devices:
        raise ValueError('Select an explicit source')
    if source == target and not local:
        raise ValueError('Use local mode for the destination itself')
    if path is None:
        paths, truncated = topology.shortest_paths(source, target)
        if not paths:
            return {'status': 'blocked', 'errors': ['No approved path'], 'devices': [], 'path': []}
        if len(paths) != 1 or truncated:
            return {'status': 'choose_path', 'paths': paths, 'more_equal_paths': truncated}
        path = paths[0]
    nodes, hops = topology.route(source, target, path)
    errors, warnings = [], [
        'Preview only; no command has been executed.',
        'Logical topology and configured membership do not establish active STP forwarding.',
        'Fresh configuration, link identity, management access and rollback must be rechecked before Apply.',
    ]
    if not local:
        warnings.append('Source is an observed or manually selected anchor, not a verified gateway or service origin.')
    result = {'schema_version': 1, 'status': 'blocked', 'vlan': vid, 'source': source,
              'target': target, 'target_ports': sorted(ports, key=port_key), 'local': local,
              'path': hops, 'devices': [], 'errors': errors, 'warnings': warnings}
    if tagged_ports:
        result['target_tagged_ports'] = sorted(tagged_ports, key=port_key)
        warnings.append('Local tagged ports are explicitly selected; no peer configuration or forwarding is verified.')
    now = now or datetime.now(timezone.utc)
    for d in nodes:
        snap = snapshots.get(d)
        errors.extend(f"{devices[d]['name']}: {e}" for e in snapshot_errors(devices[d], snap, preview=True))
        if snap:
            try:
                stamp = datetime.fromisoformat(snap['collected_at'].replace('Z', '+00:00'))
                if (now - stamp).total_seconds() > 86400:
                    warnings.append(f"{devices[d]['name']}: snapshot older than 24 hours")
                if (stamp - now).total_seconds() > 300:
                    errors.append(f"{devices[d]['name']}: snapshot in the future")
            except (ValueError, KeyError, TypeError):
                errors.append(f"{devices[d]['name']}: invalid collection timestamp")
    if errors:
        return result
    docs = {d: snapshots[d]['normalized'] for d in nodes}
    has_cx = any(doc.get('platform') == 'aruba_aoscx' for doc in docs.values())
    if has_cx:
        result['cx_route'] = True
        warnings.append('AOS-CX route: live writes require an additional deployment gate and explicit confirmation after a successful check.')
    anchor = docs[source]['vlans'].get(str(vid))
    if not local and anchor is None and not new_source:
        errors.append('VLAN missing at source; explicitly choose new-source mode or another source')
    if new_source and anchor is not None:
        errors.append('New-source mode requires VLAN absent at source')
    if new_source:
        warnings.append('New VLAN on selected source; gateway, addressing and DHCP services are not provisioned.')
    if anchor and not (anchor.get('tagged_ports') or anchor.get('untagged_ports')) and not local:
        warnings.append('Source VLAN has no listed members; confirm that it is the intended anchor.')
    effective_name = name if name is not None else ((anchor or {}).get('name') or f'VLAN{vid}')
    if not safe_name(effective_name):
        errors.append('VLAN name must use 1–32 safe ASCII characters')
    result['vlan_name'] = effective_name
    uplinks = defaultdict(set)
    for hop in hops:
        uplinks[hop['from']].add(hop['from_port'])
        uplinks[hop['to']].add(hop['to_port'])
    if local:
        uplinks[target].update(tagged_ports)
    changes = {}
    for d in nodes:
        doc = docs[d]
        prefix = devices[d]['name'] + ': '
        cx = doc.get('platform') == 'aruba_aoscx'
        existing = doc['vlans'].get(str(vid))
        protected = protected_vlans(devices[d], doc)
        delta = changes[d] = []
        if vid == 1 or vid in protected:
            errors.append(prefix + 'Target VLAN is default, management, primary or L3 VLAN (protected)')
        if existing is None:
            capacity = doc.get('management', {}).get('max_vlans')
            if cx:
                if not cx_safe_name(effective_name):
                    errors.append(prefix + 'New CX VLAN name must be a safe single ASCII token')
                capacity = 512 if capacity is None else min(capacity, 512) if type(capacity) is int else capacity
            if capacity is not None and (type(capacity) is not int or len(doc['vlans']) >= capacity):
                errors.append(prefix + 'Configured VLAN capacity exhausted or invalid')
            if capacity is None:
                warnings.append(prefix + 'VLAN capacity not explicitly configured; verify before Apply')
            delta.append({'action': 'create_vlan', 'before': None, 'after': {'vid': vid, 'name': effective_name}})
            if cx:
                automatic = []
                for p, iface in sorted(doc['interfaces'].items(), key=lambda item: port_key(item[0])):
                    if iface.get('l2_mode') == 'trunk' and (iface.get('trunk_allowed_all') is True
                            or vid in iface.get('allowed_vlans', [])):
                        before = {'untagged': iface['untagged_vlan'], 'tagged': sorted(iface['tagged_vlans'])}
                        delta.append({'action': 'implicit_tagged', 'port': p, 'before': before,
                                      'implicit_policy': 'all' if iface.get('trunk_allowed_all') is True else 'explicit',
                                      'after': {'untagged': before['untagged'], 'tagged': sorted(before['tagged'] + [vid])}})
                        automatic.append(p)
                if any(c.get('implicit_policy') == 'explicit' for c in delta):
                    warnings.append(prefix + 'Explicit allowlist references the absent VLAN; live changes are blocked until safe restoration is supported.')
                if automatic:
                    warnings.append(prefix + 'Creating VLAN also changes membership on existing allowed trunks (including off-path ports): ' + ', '.join(automatic))
        elif existing.get('name') != effective_name:
            warnings.append(prefix + 'Existing VLAN name differs; preserve existing name, no rename')
        for port, mode in ([(p, 'tagged') for p in sorted(uplinks[d], key=port_key)] +
                           ([(p, 'untagged') for p in sorted(ports, key=port_key)] if d == target else [])):
            iface = doc['interfaces'].get(port)
            if not doc_port(doc, port) or not iface:
                errors.append(prefix + f'Port {port} not observed')
                continue
            if 'admin_enabled' not in iface or iface['admin_enabled'] is False:
                errors.append(prefix + f'Port {port} disabled or admin state unavailable in parser')
                continue
            old, tags = iface['untagged_vlan'], sorted(iface['tagged_vlans'])
            before = {'untagged': old, 'tagged': tags}
            if mode == 'tagged':
                if local or cx:
                    reason = tagged_block_reason(doc, port, vid)
                    if reason:
                        errors.append(prefix + f'Port {port}: {reason}')
                        continue
                if old == vid:
                    errors.append(prefix + f'Port {port} already untagged in target VLAN; mode conversion blocked')
                    continue
                if vid in tags:
                    continue
                if cx and (iface.get('trunk_allowed_all') is True or vid in iface.get('allowed_vlans', [])):
                    # Existing policy covers the new VLAN; the implicit delta above
                    # records its effect even on trunks outside the selected path.
                    if existing is None:
                        continue
                    errors.append(prefix + f'Port {port}: configured trunk policy disagrees with existing VLAN')
                    continue
                if old is None and not tags:
                    errors.append(prefix + f'Port {port} has no observed membership')
                    continue
                change = {'action': 'add_tagged', 'port': port, 'before': before,
                          'after': {'untagged': old, 'tagged': sorted(tags + [vid])}}
                if cx:
                    change['allowed_before'] = sorted(iface['allowed_vlans'])
                delta.append(change)
            else:
                reason = access_block_reason(doc, topology, d, port, protected)
                if reason or port in uplinks[d]:
                    errors.append(prefix + f'Port {port}: {reason or "Selected path endpoint"}')
                    continue
                if old == vid:
                    continue
                warnings.append(prefix + f'Port {port}: client connectivity may change ({old} -> {vid})')
                delta.append({'action': 'move_untagged', 'port': port, 'before': before,
                              'after': {'untagged': vid, 'tagged': tags}})
    for hop in hops:
        if hop['status'] == 'verified':
            try:
                observed = datetime.fromisoformat(hop['last_seen'].replace('Z', '+00:00'))
                if (now - observed).total_seconds() > 86400:
                    warnings.append(f"Link {hop['id']}: last observation older than 24 hours")
                if (observed - now).total_seconds() > 300:
                    errors.append(f"Link {hop['id']}: observation timestamp in the future")
            except (AttributeError, ValueError, TypeError):
                warnings.append(f"Link {hop['id']}: missing or invalid observation timestamp")
    if errors:
        return result
    for d in nodes:
        snap = snapshots[d]
        cx = docs[d].get('platform') == 'aruba_aoscx'
        forward, rollback = (cx_commands if cx else commands)(vid, effective_name, changes[d])
        result['devices'].append({'id': d, 'name': devices[d]['name'], 'snapshot_id': snap['id'],
                                  'source_hash': snap['source_hash'], 'collected_at': snap['collected_at'],
                                  'changes': changes[d], 'commands': forward, 'rollback_commands': rollback})
    result['status'] = 'preview' if any(r['changes'] for r in result['devices']) else 'noop'
    return result
