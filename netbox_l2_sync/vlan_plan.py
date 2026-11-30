#!/usr/bin/env python3
"""Read-only VLAN Planner CLI. Reads the existing NetBox REST API; never applies changes."""
import argparse
import json
import os
from pathlib import Path
import sys
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
from planner.core import candidates, plan
from planner.graph import Topology
from netbox_sync import NetBoxAPI, env_from_project, object_id


def pages(api, path):
    offset = 0
    while True:
        data = api.req(path, params={'limit': 200, 'offset': offset})
        if isinstance(data, list):
            if offset:
                raise ValueError('Unexpected unpaginated response')
            yield from data
            return
        rows = data['results']
        yield from rows
        if not data.get('next'):
            return
        if not rows:
            raise ValueError('Empty paginated response')
        offset += len(rows)


def label(value, key):
    return value.get(key, '') if isinstance(value, dict) else ''


def load(api):
    devices, types = {}, {}
    for d in pages(api, 'dcim/devices/'):
        platform = label(d.get('platform'), 'slug')
        dt = d.get('device_type') or {}
        manufacturer = label(dt.get('manufacturer'), 'slug')
        if platform == 'arubaos-switch' and not manufacturer:
            tid = object_id(dt)
            if tid not in types:
                types[tid] = api.req(f'dcim/device-types/{tid}/')
            dt = types[tid]
            manufacturer = label(dt.get('manufacturer'), 'slug')
        devices[d['id']] = {'name': d['name'], 'platform': platform,
                            'manufacturer': manufacturer, 'model': dt.get('model', ''),
                            'active': label(d.get('status'), 'value') == 'active',
                            'ip': label(d.get('primary_ip4'), 'address').split('/')[0]}
    snapshots = {}
    for s in pages(api, 'plugins/l2-topology/config-snapshots/'):
        d = object_id(s['device'])
        if d not in devices:
            raise ValueError('Snapshot device not visible')
        old = snapshots.get(d)
        key = lambda row: (datetime.fromisoformat(row['collected_at'].replace('Z', '+00:00')), row['id'])
        if old is None or key(s) > key(old):
            snapshots[d] = s
    interfaces = {}
    links = []
    def interface(pk):
        if not pk:
            return None, None
        if pk not in interfaces:
            i = api.req(f'dcim/interfaces/{pk}/')
            d = object_id(i['device'])
            if d not in devices or i['id'] != pk:
                raise ValueError('Topology endpoint not visible')
            interfaces[pk] = d, i['name']
        return interfaces[pk]
    for link in pages(api, 'plugins/l2-topology/links/'):
        a, ap = interface(object_id(link['local_interface']))
        b, bp = interface(object_id(link.get('remote_interface')))
        links.append({'id': link['id'], 'a_device': a, 'a_port': ap, 'b_device': b, 'b_port': bp,
                      'parent_device': object_id(link.get('parent_device')),
                      **{k: link.get(k) for k in ('status', 'manual_lock', 'allow_automation', 'last_seen', 'last_updated')}})
    return devices, snapshots, Topology(links)


def unique_device(devices, name):
    matches = [d for d, row in devices.items() if row['name'] == name]
    if len(matches) != 1:
        raise ValueError('Device name missing or ambiguous')
    return matches[0]


def port_list(value):
    from re import fullmatch
    if not fullmatch(r'[1-9][0-9]{0,2}(?:-[1-9][0-9]{0,2})?(?:,[1-9][0-9]{0,2}(?:-[1-9][0-9]{0,2})?)*', value):
        raise ValueError('Invalid port list (example: 7,8,10-12)')
    result = []
    for part in value.split(','):
        ends = [int(n) for n in part.split('-')]
        if ends[-1] < ends[0]:
            raise ValueError('Invalid port range')
        result.extend(str(n) for n in range(ends[0], ends[-1] + 1))
    if len(set(result)) != len(result):
        raise ValueError('Duplicate port selection')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--vid', required=True, type=int, choices=range(1, 4095), metavar='1..4094')
    p.add_argument('--target', required=True)
    p.add_argument('--ports', help='Comma-separated ports/ranges, e.g. 7,8,10-12')
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--source')
    modes.add_argument('--local', action='store_true')
    p.add_argument('--path', help='Comma-separated link IDs in source-to-target order')
    p.add_argument('--new-source', action='store_true')
    p.add_argument('--name')
    args = p.parse_args()
    if (args.path or args.new_source) and not args.source:
        p.error('--path and --new-source require --source')
    if (args.source or args.local) and not args.ports:
        p.error('--ports is required when building a plan')
    env_from_project(ROOT / '.env')
    url, token = os.getenv('NETBOX_URL'), os.getenv('NETBOX_TOKEN')
    if not url or not token:
        p.error('Missing NETBOX_URL or NETBOX_TOKEN')
    try:
        api = NetBoxAPI(url, token, apply=False)
        devices, snapshots, graph = load(api)
    except Exception:
        print('Unable to read complete NetBox inventory/topology/configuration data; check API access and connection.', file=sys.stderr)
        return 2
    try:
        target = unique_device(devices, args.target)
        if not args.source and not args.local:
            result = {'status': 'select_source', 'vlan': args.vid, 'target': args.target,
                      'candidates': candidates(devices, snapshots, graph, args.vid, target),
                      'excluded_links': dict(graph.excluded),
                      'note': 'Candidates are observed VLAN anchors, not verified gateways. Explicit source selection required.'}
        else:
            source = unique_device(devices, args.source) if args.source else None
            path = [int(v) for v in args.path.split(',')] if args.path else None
            result = plan(devices, snapshots, graph, vid=args.vid, target=target,
                          ports=port_list(args.ports), source=source, path=path,
                          local=args.local, new_source=args.new_source, name=args.name)
            result['excluded_links'] = dict(graph.excluded)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result['status'] in ('blocked', 'choose_path') else 0
    except ValueError as exc:
        print(f'Planner: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
