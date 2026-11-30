"""Read-only map adapter for the existing planner core. No API tokens or writes."""
import re
from urllib.parse import urlencode
from django.core.exceptions import PermissionDenied
from django.core import signing
from collections import Counter
from dcim.models import Device, Interface
from ipam.models import IPAddress
from .models import LogicalLink
from .network_views import latest_snapshots
from .config_display import build_display
from .network_display import port_panel
from .planner.graph import Topology
from .planner.core import candidates, plan, access_block_reason, selection_inputs, tagged_block_reason
from .planner.validation import snapshot_errors, protected_vlans, preview_port

PERMISSIONS = ('netbox_l2_topology.view_logicallink', 'netbox_l2_topology.view_configsnapshot',
               'dcim.view_device', 'dcim.view_interface', 'ipam.view_ipaddress')


def can_plan(user):
    return user.has_perms(PERMISSIONS)


def visible_ips(user, devices):
    """Resolve only inventory IPs visible to this user (IPv4, then IPv6)."""
    ids = {pk for d in devices for pk in (d.primary_ip4_id, d.primary_ip6_id) if pk}
    if not ids or not user.has_perm('ipam.view_ipaddress'):
        return {}
    return {pk: str(address).split('/')[0] for pk, address in
            IPAddress.objects.restrict(user, 'view').filter(pk__in=ids).values_list('pk', 'address')}


def inventory(user, *, load_snapshots=True):
    if not can_plan(user):
        raise PermissionDenied()
    rows = list(Device.objects.restrict(user, 'view').select_related('device_type__manufacturer', 'platform', 'site'))
    ips = visible_ips(user, rows)
    devices = {d.pk: {'id': d.pk, 'name': d.name, 'ip': ips.get(d.primary_ip4_id, ''),
                      'display_ip': ips.get(d.primary_ip4_id) or ips.get(d.primary_ip6_id, ''),
                      'model': d.device_type.model, 'manufacturer': d.device_type.manufacturer.slug,
                      'platform': d.platform.slug if d.platform_id else '',
                      'active': d.status == 'active', 'site': d.site.slug if d.site_id else ''} for d in rows}
    snapshots = {s.device_id: {'id': s.pk, 'platform': s.platform, 'parser_schema': s.parser_schema,
                             'source_hash': s.source_hash, 'raw_available': s.has_raw,
                             'normalized': s.normalized, 'collected_at': s.collected_at.isoformat()}
                 for s in latest_snapshots(user)} if load_snapshots else {}
    interfaces = set(Interface.objects.restrict(user, 'view').filter(device_id__in=devices)
                     .values_list('pk', flat=True))
    links = []
    # Full graph independent of map visibility, site filter and selected neighborhood.
    # An invisible opposite endpoint is redacted, but still reserves the visible port.
    for l in LogicalLink.objects.select_related('local_interface', 'remote_interface').order_by('pk'):
        a, b = l.local_interface, l.remote_interface
        a_visible = a.device_id in devices and a.pk in interfaces
        b_visible = bool(b and b.device_id in devices and b.pk in interfaces)
        if not a_visible and not b_visible:
            continue
        links.append({'id': l.pk, 'a_device': a.device_id if a_visible else None,
                      'a_port': a.name if a_visible else None,
                      'b_device': b.device_id if b_visible else None,
                      'b_port': b.name if b_visible else None,
                      'status': l.status, 'manual_lock': l.manual_lock, 'allow_automation': l.allow_automation,
                      'parent_device': l.parent_device_id if a_visible and b_visible else None,
                      'last_seen': l.last_seen.isoformat() if l.last_seen else None,
                      'last_updated': l.last_updated.isoformat()})
    # Count endpoint names even when their peer is restricted. Do not let a
    # permission-filtered graph accidentally make an ambiguous port eligible.
    occupancy = Counter()
    for d, name in LogicalLink.objects.filter(local_interface__device_id__in=devices).values_list(
            'local_interface__device_id', 'local_interface__name'):
        occupancy[(d, name)] += 1
    for d, name in LogicalLink.objects.filter(remote_interface__device_id__in=devices).values_list(
            'remote_interface__device_id', 'remote_interface__name'):
        occupancy[(d, name)] += 1
    for l in links:
        if any(occupancy[(l[side + '_device'], l[side + '_port'])] > 1 for side in ('a', 'b')):
            # Both graphs must reject the ambiguous edge, even if one other
            # adjacency was invisible under interface permissions.
            l['ambiguous'] = True
    graph = Topology(links, allow_cx=True)
    potential = Topology(links, allow_off=True, allow_cx=True)
    # A restricted interface must not appear as a free access port just because
    # its neighbor record could not be displayed. Preserve occupancy by name.
    for l in LogicalLink.objects.filter(local_interface__device_id__in=devices).values_list(
            'local_interface__device_id', 'local_interface__name'):
        graph.occupied.add(l)
    for l in LogicalLink.objects.filter(remote_interface__device_id__in=devices).values_list(
            'remote_interface__device_id', 'remote_interface__name'):
        graph.occupied.add(l)
    return devices, snapshots, graph, potential


def positive_id(value, label):
    if not value:
        return None
    if not re.fullmatch(r'[1-9][0-9]{0,9}', value) or int(value) > 2147483647:
        raise ValueError('Invalid ' + label)
    return int(value)


def path_ids(value):
    if not value:
        return []
    parts = value.split(',')
    if len(parts) > 256:
        raise ValueError('Path too long')
    result = [positive_id(x, 'link ID') for x in parts]
    if None in result or len(result) != len(set(result)):
        raise ValueError('Invalid or duplicate link ID')
    return result


def automation_token(link):
    return signing.dumps({'id': link['id'], 'updated': link['last_updated']},
                         salt='l2-topology-automation-v1')


def scoped_devices(devices, site, external, map_nodes):
    external_ids = {n['device_id'] for n in map_nodes} if external else set()
    return {pk for pk, d in devices.items() if not site or d['site'] == site or pk in external_ids}


def map_context(request, vid, site, external, map_nodes, map_edges):
    devices, snaps, graph, potential = inventory(request.user)
    q = request.GET
    base = {'planner': '1'}
    if site:
        base['site'] = site
    if external:
        base['external'] = '1'
    if vid:
        base['vid'] = vid

    def url(**values):
        return request.path + '?' + urlencode({**base, **values}, doseq=True)

    scope = scoped_devices(devices, site, external, map_nodes)
    options = sorted((devices[d] for d in scope), key=lambda d: (d['name'].casefold(), d['id']))
    can_change = request.user.has_perm('netbox_l2_topology.change_logicallink')
    # Signed optimistic version for explicitly selected, visible, eligible links.
    for edge in map_edges:
        link = potential.links.get(edge['id'])
        edge['automation_eligible'] = bool(link)
        if link and can_change:
            edge['automation_token'] = automation_token(link)
    out = {'planner_can_change': can_change,'planner_mode': True, 'planner_devices': options, 'planner_errors': [],
           'planner_candidates': [], 'planner_ports': [], 'planner_path': [],
           'planner_excluded': dict(graph.excluded), 'planner_selected': False}
    try:
        target = positive_id(q.get('target'), 'destination')
        source = positive_id(q.get('source'), 'source')
        if (target is not None and target not in scope) or (source is not None and source not in scope):
            raise ValueError('Selected device outside current site scope. Change site or use All sites.')
        out.update(planner_target=target, planner_source=source,
                   planner_new_source=q.get('new_source') == '1' and (source is None or source != target),
                   planner_name=q.get('vlan_name', ''))
        if len(out['planner_name']) > 32:
            raise ValueError('VLAN name is too long')
        for node in map_nodes:
            if node['device_id'] is not None:
                if node['device_id'] == target:
                    node['planner_role'] = 'destination'
                elif node['device_id'] == source:
                    node['planner_role'] = 'source'
        if not vid or not target:
            return out
        if source is None:
            rows = [row for row in candidates(devices, snaps, graph, vid, target) if row['source'] in scope]
        else:
            paths, truncated = graph.shortest_paths(source, target)
            rows = []
            for path in paths:
                nodes, hops = graph.route(source, target, path)
                rows.append({'source': source, 'name': devices[source]['name'], 'path': path,
                             'devices': [devices[d]['name'] for d in nodes], 'hops': hops,
                             'blocked_devices': [devices[d]['name'] for d in nodes if snapshot_errors(devices[d], snaps.get(d), preview=True)],
                             'more_equal_paths': truncated,
                             'route_status': 'local_only' if source == target else 'candidate'})
                if rows[-1]['blocked_devices']:
                    rows[-1]['route_status'] = 'blocked_snapshot'
            if not paths:
                rows = [{'source': source, 'name': devices[source]['name'], 'path': None,
                         'route_status': 'no_approved_path', 'blocked_devices': [], 'devices': [], 'hops': []}]
        for row in rows:
            row['ip'] = devices[row['source']]['display_ip']
            row['reverse_count'] = sum(h['direction'] == 'child_to_parent' for h in row['hops'])
            row['unknown_count'] = sum(h['direction'] == 'undetermined' for h in row['hops'])
            if row['path'] is None and row['source'] != target:
                alternatives, truncated = potential.shortest_paths(row['source'], target)
                if alternatives:
                    path = alternatives[0]
                    nodes, hops = potential.route(row['source'], target, path)
                    off = []
                    for hop in hops:
                        hop['from_name'] = devices[hop['from']]['name']
                        hop['to_name'] = devices[hop['to']]['name']
                        if not hop['automation']:
                            hop['token'] = automation_token(potential.links[hop['id']])
                            off.append(hop)
                    if off:
                        row['potential_hops'] = hops
                        row['potential_off'] = off
                        row['potential_blocked'] = [devices[d]['name'] for d in nodes if snapshot_errors(devices[d], snaps.get(d), preview=True)]
                        row['potential_more'] = truncated or len(alternatives) > 1
            if row['path'] is not None:
                row['choose_url'] = url(target=target, source=row['source'],
                    chosen=1, path=','.join(map(str, row['path'])),
                    new_source='1' if out['planner_new_source'] and row['source'] != target else '0',
                    vlan_name=out['planner_name'])
        out['planner_candidates'] = rows
        if source is None:
            anchors = {}
            for row in rows:
                state = ('no approved path' if row['path'] is None else
                         'source · blocked' if row['blocked_devices'] else 'possible source')
                priority = {'no approved path': 0, 'source · blocked': 1, 'possible source': 2}
                previous = anchors.get(row['source'], 'no approved path')
                anchors[row['source']] = max(previous, state, key=priority.get)
            for node in map_nodes:
                if node['device_id'] in anchors and node['device_id'] != target:
                    node['planner_role'] = anchors[node['device_id']]
        if q.get('chosen') != '1' or source is None:
            return out
        path = path_ids(q.get('path', ''))
        nodes, hops = graph.route(source, target, path)
        # The selected path is recomputed from current approved links, not trusted from the URL.
        out.update(planner_selected=True, planner_path_ids=','.join(map(str, path)),
                   planner_source_device=devices[source], planner_target_device=devices[target])
        visible = {e['id'] for e in map_edges}
        out['planner_hidden_count'] = len(set(path) - visible)
        for hop in hops:
            hop['from_name'] = devices[hop['from']]['name']
            hop['to_name'] = devices[hop['to']]['name']
            hop['from_ip'] = devices[hop['from']]['display_ip']
            hop['to_ip'] = devices[hop['to']]['display_ip']
            hop['visible'] = hop['id'] in visible
        out['planner_path'] = hops
        full = dict(base)
        full.pop('site', None)
        full.pop('external', None)
        full.update(target=target, source=source, chosen=1, path=out['planner_path_ids'],
                    new_source='1' if out['planner_new_source'] else '0', vlan_name=out['planner_name'])
        out['planner_full_url'] = request.path + '?' + urlencode(full)
        for n in map_nodes:
            n['planner_role'] = ('source / destination' if n['device_id'] == target == source else
                                 'source' if n['device_id'] == source else
                                 'destination' if n['device_id'] == target else
                                 'transit' if n['device_id'] in nodes else '')
        for e in map_edges:
            e['planner_selected'] = e['id'] in path
        snap = snaps.get(target)
        errors = snapshot_errors(devices[target], snap, preview=True)
        out['planner_target_errors'] = errors
        selected_ports = q.getlist('port')
        selected_tagged = []
        local = source == target
        out['planner_local'] = local
        for choice in q.getlist('local_port'):
            if not choice:
                continue
            if not local or choice[:2] not in ('U:', 'T:') or not preview_port(choice[2:]):
                raise ValueError('Invalid local port selection')
            (selected_ports if choice.startswith('U:') else selected_tagged).append(choice[2:])
        selected = selected_ports + selected_tagged
        if len(selected) > 256 or len(set(selected)) != len(selected):
            raise ValueError('Invalid or overlapping port selection')
        if snap and not errors:
            doc = snap['normalized']
            ports = build_display(doc)['ports']
            protected = protected_vlans(devices[target], doc)
            for port in ports:
                port['planner_reason'] = access_block_reason(doc, graph, target, port['port'], protected)
                port['planner_checked'] = port['port'] in selected_ports
                if local:
                    port['planner_tagged_reason'] = tagged_block_reason(doc, port['port'], vid)
                    port['planner_tagged_checked'] = port['port'] in selected_tagged
            out.update(planner_ports=ports, planner_legend=port_panel(ports, 'vlan'))
        if q.get('preview') == '1':
            inputs = selection_inputs(vid=vid, target=target, ports=selected_ports,
                                      source=source, path=path,
                                      new_source=out['planner_new_source'],
                                      name=q.get('vlan_name') or None,
                                      tagged_ports=selected_tagged)
            result = plan(devices, snaps, graph, **inputs)
            if result['status'] == 'preview':
                from .change_plan_views import VIEW, ADD, signed_preview
                from .planner.approval import record
                if request.user.has_perms((VIEW, ADD)):
                    out['preview_token'] = signed_preview(request.user, inputs, record(inputs, result, devices))
            out['planner_result'] = result
            for row in result.get('devices', []):
                row['ip'] = devices[row['id']]['display_ip']
                row['command_text'] = '\n'.join(row['commands'])
                row['rollback_text'] = '\n'.join(row['rollback_commands'])
        return out
    except ValueError as exc:
        out['planner_errors'].append(str(exc))
        return out
