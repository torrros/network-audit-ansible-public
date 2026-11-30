#!/usr/bin/env python3
"""Offline-first LLDP/config synchronization for NetBox 4.6 L2 Topology plugin.

Defaults to preview. Does not push switch configurations or create NetBox Cable.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from datetime import datetime
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from pipeline import config_key, digest, latest_docs, parse_edges, sanitize_config, to_timestamp
from stale import mark_stale as mark_missing_links_stale



from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("NetBox API redirects are not allowed")


def https_origin(url):
    parsed = urlsplit(url)

    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password):
        raise ValueError("NetBox API requires HTTPS")

    return parsed.hostname, parsed.port or 443


class NetBoxAPI:
    def __init__(self, url, token, apply=False):
        self.url = url.rstrip('/')
        self.apply = apply
        self.token = token
        self.origin = https_origin(self.url)
        self.opener = build_opener(NoRedirect())
        self.base = self.url + '/api/'
        self.auth = os.getenv('NETBOX_AUTH_SCHEME', 'Token')
        self.generated_id = -1
        self.counts = {'create': 0, 'update': 0, 'unchanged': 0, 'locked': 0}

    def req(self, path, method='GET', payload=None, params=None):
        url = self.base + path.lstrip('/')
        if params:
            url += '?' + urlencode(params)
        hdr = {'Authorization': self.auth + ' ' + self.token, 'Accept': 'application/json'}
        if method != 'GET':
            hdr['Content-Type'] = 'application/json'
            hdr['X-L2-Automation'] = '1'
        data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
        if https_origin(url) != self.origin:
            raise ValueError("Unsafe NetBox API URL")

        request = Request(url, data=data, headers=hdr, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                body = response.read()
                return json.loads(body) if body else None
        except HTTPError as e:
            msg = ('configuration request failed (response suppressed)' if 'config-snapshots' in path and method != 'GET'
                   else e.read().decode(errors='replace')[:600])
            raise RuntimeError(f'NetBox {method} {path}: HTTP {e.code}: {msg}') from e
        except URLError as e:
            raise RuntimeError(f'NetBox connection error: {e.reason}') from e

    def one(self, path, params):
        data = self.req(path, params={**params, 'limit': 2})
        results = data.get('results', data) if isinstance(data, dict) else data
        if len(results) > 1:
            raise ValueError(f'Ambiguous NetBox lookup in {path}: {params}')
        return results[0] if results else None

    def upsert(self, path, lookup, payload, *, lock=False):
        before = self.one(path, lookup)
        if before and lock and before.get('manual_lock'):
            self.counts['locked'] += 1
            return before
        if before:
            changes = {k: v for k, v in payload.items() if before.get(k) != v}
            if not changes:
                self.counts['unchanged'] += 1
                return before
            if 'last_seen' in changes and before.get('last_seen') and payload.get('last_seen'):
                def date(v): return datetime.fromisoformat(v.replace('Z', '+00:00'))
                if date(before['last_seen']) > date(payload['last_seen']):
                    self.counts['unchanged'] += 1
                    return before
            self.counts['update'] += 1
            print(' UPDATE', path, lookup, ','.join(changes))
            if self.apply:
                return self.req(f"{path}{before['id']}/", 'PATCH', changes)
            return {**before, **changes}
        self.counts['create'] += 1
        print(' CREATE', path, lookup)
        if self.apply:
            return self.req(path, 'POST', payload)
        fake = {'id': self.generated_id, **payload}
        self.generated_id -= 1
        return fake


def env_from_project(path):
    """Load local project configuration without overriding exported secrets."""
    if not path.is_file():
        return
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.removeprefix('export ').split('=', 1)
        if key.strip() in ('NETBOX_URL', 'NETBOX_TOKEN', 'NETBOX_AUTH_SCHEME'):
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def ensure_device(api, name, cache):
    if name not in cache:
        device = api.one('dcim/devices/', {'name': name})
        if not device or device.get('name') != name:
            raise ValueError(f'Device {name} not found in NetBox, import it first')
        cache[name] = device
    return cache[name]


def ensure_interface(api, dev, port, cache, *, create):
    key = (dev['id'], port)
    if key in cache:
        return cache[key]
    existing = api.one('dcim/interfaces/', {'device_id': dev['id'], 'name': port})
    if existing:
        cache[key] = existing
        return existing
    if not create:
        raise ValueError(f'Interface {dev["name"]}:{port} missing; add --create-interfaces')
    payload = {'device': dev['id'], 'name': port, 'type': 'other', 'enabled': True,
               'description': 'LLDP-discovered; actual media type requires verification'}
    api.counts['create'] += 1
    print(' CREATE dcim/interfaces/', f'{dev["name"]}:{port} (type=other)')
    if api.apply:
        created = api.req('dcim/interfaces/', 'POST', payload)
    else:
        created = {'id': api.generated_id, **payload}
        api.generated_id -= 1
    cache[key] = created
    return created



def object_id(value):
    """Accept an ID or a nested NetBox API object."""
    return value.get("id") if isinstance(value, dict) else value


def interface_pair(link):
    a = object_id(link.get("local_interface"))
    b = object_id(link.get("remote_interface"))
    return tuple(sorted((a, b))) if a and b else None


def is_manual(link):
    return (
        link.get("protocol") == "manual"
        or bool(link.get("manual_lock"))
    )



def canonical_port_name(value):
    """Normalize Cisco interface names without interpreting aliases."""
    port = "".join(str(value or "").lower().split())

    for full, short in (
        ("gigabitethernet", "gi"),
        ("tengigabitethernet", "te"),
        ("fastethernet", "fa"),
        ("ethernet", "eth"),
    ):
        if port.startswith(full):
            suffix = port[len(full):]
            if re.fullmatch("[0-9]+(/[0-9]+)+", suffix):
                return short + suffix

    return port


def pages(api, path, params=None):
    """Page through the visible API catalog without trusting external next URLs."""
    offset = 0
    seen = set()
    while True:
        data = api.req(path, params={**(params or {}), 'limit': 200, 'offset': offset})
        if not isinstance(data, dict) or not isinstance(data.get('results'), list):
            raise ValueError('Unexpected paginated API response')
        rows = data['results']
        for item in rows:
            pk = item.get('id')
            if type(pk) is not int or pk in seen:
                raise ValueError('Duplicate or missing paginated object ID')
            seen.add(pk)
            yield item
        if not data.get('next'):
            break
        if not rows:
            raise ValueError('Incomplete pagination')
        offset += len(rows)


def primary_ipv4(device):
    return str((device.get('primary_ip4') or {}).get('address') or '').split('/')[0]


def device_catalog(api, docs):
    """One catalog read per synchronization; never infer coverage from it."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox-plugin/netbox_l2_topology'))
    from platform_registry import api_platform
    catalog, grouped = [], {}
    for dev in pages(api, 'dcim/devices/'):
        name = dev.get('name')
        if not isinstance(name, str) or not name:
            continue
        maker = ((dev.get('device_type') or {}).get('manufacturer') or {}).get('slug')
        platform = api_platform(dev) or ('cisco_ios' if maker == 'cisco' else 'other')
        catalog.append({'name': name, 'management_ip': primary_ipv4(dev), 'platform': platform})
        grouped.setdefault(name.casefold(), []).append(dev)
    devices = {v[0]['name']: v[0] for v in grouped.values() if len(v) == 1}
    for doc in docs:
        ident = doc['identity']
        device = devices.get(ident['inventory_name'])
        if not device or primary_ipv4(device) != ident.get('management_ip'):
            raise ValueError('LLDP source identity changed or ambiguous')
    return catalog, devices


def remote_interface(api, dev, port, platform, cache, port_indexes, *, create):
    """Match canonical aliases before creating a port; unknown vendors existing only."""
    if dev['id'] not in port_indexes:
        index = {}
        for iface in pages(api, 'dcim/interfaces/', {'device_id': dev['id']}):
            if object_id(iface.get('device')) != dev['id']:
                raise ValueError('Unexpected interface owner')
            index.setdefault(canonical_port_name(iface['name']), []).append(iface)
        port_indexes[dev['id']] = index
    index = port_indexes[dev['id']]
    canonical = canonical_port_name(port)
    matches = index.get(canonical, [])
    if len(matches) > 1:
        return None
    if matches:
        return matches[0]
    if not create or platform not in ('aruba_aoss', 'aruba_aoscx', 'cisco_ios'):
        return None
    name = port
    if platform == 'cisco_ios':
        prefix = re.match(r'(gi|te|fa|eth)(\d+(?:/\d+)+)$', canonical)
        if not prefix:
            return None
        name = {'gi': 'GigabitEthernet', 'te': 'TenGigabitEthernet',
                'fa': 'FastEthernet', 'eth': 'Ethernet'}[prefix[1]] + prefix[2]
    iface = ensure_interface(api, dev, name, cache, create=True)
    index[canonical] = [iface]
    return iface


def promotion_match(api, old, source_iface, remote_identity, remote_device, remote_port):
    """An unresolved automatic link may become a real pair, never a rewire."""
    if (old.get('protocol') != 'lldp' or is_manual(old) or old.get('allow_automation')
            or old.get('status') not in ('candidate', 'stale')
            or object_id(old.get('local_interface')) != source_iface
            or old.get('remote_interface') or not old.get('remote_endpoint')
            or not remote_identity or not remote_identity.startswith('ip:')
            or canonical_port_name(old.get('remote_port')) != canonical_port_name(remote_port)):
        return False
    endpoint_id = object_id(old['remote_endpoint'])
    endpoint = api.req(f'plugins/l2-topology/endpoints/{endpoint_id}/')
    return (endpoint.get('id') == endpoint_id and not endpoint.get('manual_lock')
            and endpoint.get('identity_key') == remote_identity
            and endpoint.get('management_ip') == remote_identity[3:]
            and object_id(endpoint.get('resolved_device')) in (None, remote_device))


def load_link_index(api):
    """Read existing logical links before generating changes."""
    records = []
    offset = 0

    while True:
        data = api.req(
            "plugins/l2-topology/links/",
            params={"limit": 200, "offset": offset},
        )

        if not isinstance(data, dict) or not isinstance(
            data.get("results"), list
        ):
            raise ValueError("Unexpected links API response")

        page = data["results"]
        records.extend(page)

        if not data.get("next"):
            break

        if not page:
            raise ValueError("Incomplete links pagination")

        offset += len(page)

    by_pair = {}
    by_key = {}
    manual_ports = set()

    for link in records:
        pair = interface_pair(link)

        if pair:
            if pair in by_pair:
                raise ValueError(
                    f"Duplicate existing link pair: {pair}. "
                    "Resolve it before synchronization."
                )
            by_pair[pair] = link

        by_key[link["link_key"]] = link

        if is_manual(link):
            a = object_id(link.get("local_interface"))
            b = object_id(link.get("remote_interface"))
            manual_ports.update(
                port for port in (a, b) if port
            )

    print(
        f"Existing links: {len(records)}, "
        f"manual protected ports: {len(manual_ports)}"
    )

    return by_pair, by_key, manual_ports


def reconcile_observed_link(
    api, link_data, by_pair, by_key, manual_ports,
    remote_identity="", source_iface=None, remote_device=None, remote_port="",
    partial=False
):
    """Reconcile LLDP evidence without overwriting manual topology."""
    key = link_data["link_key"]
    pair = interface_pair(link_data)

    pair_match = by_pair.get(pair) if pair else None
    key_match = by_key.get(key)

    if (
        pair_match and key_match
        and pair_match["id"] != key_match["id"]
    ):
        raise ValueError(
            "Conflicting pair and link_key identities"
        )

    existing = pair_match or key_match
    if existing is None and pair and source_iface and remote_device:
        matches = [old for old in by_key.values()
                   if promotion_match(api, old, source_iface, remote_identity, remote_device, remote_port)]
        if len(matches) > 1:
            raise ValueError('Ambiguous unresolved link promotion')
        if matches:
            existing = matches[0]
            print(' PROMOTE existing endpoint link:', existing['id'])

    if existing:
        existing_pair = interface_pair(existing)

        if pair and existing_pair and pair != existing_pair:
            raise ValueError(
                "Link key refers to different interface pair"
            )

        if is_manual(existing) or existing.get('status') in ('manual', 'disabled'):
            api.counts["manual_preserved"] = (
                api.counts.get("manual_preserved", 0) + 1
            )
            print(
                " MANUAL PRESERVED:",
                existing["link_key"]
            )
            return

    ports = {
        object_id(link_data.get("local_interface")),
        object_id(link_data.get("remote_interface")),
    }
    ports.discard(None)


    # An unresolved LLDP endpoint may already be represented by a
    # real NetBox device-to-device link. Match only when BOTH the
    # management IP and the physical port name agree.
    if (
        existing is None
        and not link_data.get("remote_interface")
        and isinstance(remote_identity, str)
        and remote_identity.startswith("ip:")
    ):
        local_id = object_id(link_data.get("local_interface"))

        owners = [
            item for item in by_key.values()
            if local_id in {
                object_id(item.get("local_interface")),
                object_id(item.get("remote_interface")),
            }
        ]

        if len(owners) == 1:
            old = owners[0]
            old_a = object_id(old.get("local_interface"))
            old_b = object_id(old.get("remote_interface"))

            remote_id = old_b if local_id == old_a else old_a

            if remote_id:
                remote_iface = api.req(
                    f"dcim/interfaces/{remote_id}/"
                )
                device_id = object_id(remote_iface.get("device"))
                remote_device = api.req(
                    f"dcim/devices/{device_id}/"
                )

                primary = remote_device.get("primary_ip4")
                primary_ip = (
                    str(primary.get("address") or "").split("/")[0]
                    if isinstance(primary, dict) else ""
                )

                lldp_ip = remote_identity.removeprefix("ip:")

                port_match = (
                    canonical_port_name(link_data.get("remote_port"))
                    == canonical_port_name(remote_iface.get("name"))
                )

                if primary_ip == lldp_ip and port_match:
                    api.counts["ip_port_matched"] = (
                        api.counts.get("ip_port_matched", 0) + 1
                    )

                    print(
                        " MATCH existing IP+PORT:",
                        "link_id=", old["id"],
                    )

                    if is_manual(old):
                        api.counts["manual_preserved"] = (
                            api.counts.get("manual_preserved", 0) + 1
                        )
                        print(" MANUAL PRESERVED:", old["link_key"])
                    else:
                        changes = {
                            "last_seen": link_data["last_seen"]
                        }

                        if old.get("status") == "stale":
                            changes["status"] = "candidate"

                        api.upsert(
                            "plugins/l2-topology/links/",
                            {"link_key": old["link_key"]},
                            changes,
                            lock=True,
                        )

                    return interface_pair(old)

    if ports & manual_ports:
        api.counts["manual_conflicts"] = (
            api.counts.get("manual_conflicts", 0) + 1
        )
        print(
            " REVIEW: LLDP differs from a protected manual "
            "connection on interface(s)",
            sorted(ports & manual_ports),
        )
        return

    # Prevent a second LogicalLink from occupying an existing
    # interface, even when LLDP reports an unresolved endpoint.
    # Never automatically rewire an existing connection.
    occupied = [
        other
        for other in by_key.values()
        if (
            (existing is None or other["id"] != existing["id"])
            and ports & {
                object_id(other.get("local_interface")),
                object_id(other.get("remote_interface")),
            }
        )
    ]

    if occupied:
        ids = sorted({other["id"] for other in occupied})
        api.counts["port_conflicts"] = (
            api.counts.get("port_conflicts", 0) + 1
        )
        print(
            " REVIEW existing link occupies LLDP port:",
            "link_ids=", ids,
            "interfaces=", sorted(ports),
        )
        return

    if existing:
        # Preserve the existing record's identity.
        # In particular, avoid a second link with a new hash.
        actual_key = existing["link_key"]
        payload = {**link_data, "link_key": actual_key}
        if existing.get('status') == 'verified' and payload['status'] == 'candidate' and partial:
            # A unilateral refresh is not fresh reciprocal evidence.
            payload.pop('status')
            payload.pop('last_seen')
        elif existing.get('allow_automation') and payload['status'] not in ('verified', 'manual'):
            print(' REVIEW approved link has changed evidence:', existing['id'])
            api.counts['port_conflicts'] = api.counts.get('port_conflicts', 0) + 1
            return
        result = api.upsert(
            "plugins/l2-topology/links/",
            {"link_key": actual_key},
            payload,
            lock=True,
        )
    else:
        result = api.upsert(
            "plugins/l2-topology/links/",
            {"link_key": key},
            link_data,
            lock=True,
        )

    by_key[result["link_key"]] = result
    result_pair = interface_pair(result)

    if result_pair:
        by_pair[result_pair] = result


def sync_lldp(api, docs, *, create_interfaces=False, mark_stale=False, max_scan_age_hours=24):
    catalog, devices = device_catalog(api, docs)
    obs, edges = parse_edges(docs, catalog=catalog)
    print(f'LLDP preflight: {len(docs)} source devices, {len(obs)} candidate observations, {len(edges)} logical edges')
    by_pair, by_key, manual_ports = load_link_index(api)
    processed_links = set()
    observed_pairs = set()
    interfaces, port_indexes = {}, {}
    known_sources = {doc['identity']['inventory_name'] for doc in docs}
    for row in obs:
        src_dev = ensure_device(api, row['source'], devices)
        src_iface = ensure_interface(api, src_dev, row['local_port'], interfaces, create=create_interfaces)
        dest = row['remote_device']
        dest_iface = None
        endpoint = None
        if dest:
            remote_dev = ensure_device(api, dest, devices)
            dest_iface = remote_interface(api, remote_dev, row['remote_port'], row['remote_platform'],
                                          interfaces, port_indexes, create=create_interfaces)
            if not dest_iface:
                print(' REVIEW missing/ambiguous remote interface:', dest, row['remote_port'])
                continue
        else:
            if not row['remote_identity']:
                print(' REVIEW missing stable identity', row['source'], row['local_port'])
                continue
            endpoint = api.upsert('plugins/l2-topology/endpoints/',
                {'identity_key': row['remote_identity']}, {
                    'identity_key': row['remote_identity'], 'label': str(row['remote_label'])[:255],
                    'management_ip': row['remote_ip'], 'platform_hint': row['platform_hint'],
                    'first_seen': row['collected_at'], 'last_seen': row['collected_at'],
                } if not api.one('plugins/l2-topology/endpoints/', {'identity_key': row['remote_identity']}) else {
                    'label': str(row['remote_label'])[:255], 'management_ip': row['remote_ip'],
                    'platform_hint': row['platform_hint'], 'last_seen': row['collected_at'],
                }, lock=True)
        fk = digest(src_dev['id'], row['local_port'], row['remote_identity'] or dest, row['remote_port'])
        ob_data = {
            'fingerprint': fk, 'source_device': src_dev['id'], 'source_interface': src_iface['id'],
            'local_port': row['local_port'], 'remote_device': None if not dest_iface else remote_dev['id'],
            'remote_endpoint': endpoint['id'] if endpoint else None,
            'remote_port': row['remote_port'], 'protocol': 'lldp',
            'selection': row['obs']['selection'], 'source_status': 'current',
            'collected_at': row['collected_at'], 'last_seen': row['collected_at'],
            'context': {'chassis_type': row['obs'].get('chassis_type'),
                        'chassis_id': row['obs'].get('chassis_id'),
                        'capabilities_enabled': row['obs'].get('capabilities_enabled') or [],
                        'local_interface_config': row['obs'].get('local_interface_config') or {}},
        }
        api.upsert('plugins/l2-topology/observations/', {'fingerprint': fk}, ob_data)
        # For known 2530s, canonicalize both directions by NetBox interface IDs.
        akey = 'iface:' + str(src_iface['id'])
        bkey = ('iface:' + str(dest_iface['id'])) if dest_iface else ('endpoint:' + str(row['remote_identity']) + ':' + row['remote_port'])
        lk = digest(*sorted([akey, bkey]))
        status = edges[row['key']]['status']
        # Use stable orientation for known endpoints to prevent flip-flopping
        # when both switches independently report the same adjacency.
        first_iface, second_iface = (src_iface, dest_iface)
        if dest_iface and (str(row['remote_device']).casefold(), row['remote_port']) < (row['source'].casefold(), row['local_port']):
            first_iface, second_iface = (dest_iface, src_iface)
        link_data = {
            'link_key': lk, 'local_interface': first_iface['id'],
            'remote_interface': second_iface['id'] if dest_iface else None,
            'remote_endpoint': endpoint['id'] if endpoint else None,
            'remote_port': row['remote_port'] if endpoint else '',
            'protocol': 'lldp', 'status': status, 'last_seen': row['collected_at'],
            # NEVER automatically opt in to config changes.
        }
        # Observations are stored above for every LLDP direction.
        # The effective undirected LogicalLink is reconciled once.
        pair = interface_pair(link_data)
        if pair:
            observed_pairs.add(pair)

        if lk not in processed_links:
            processed_links.add(lk)
            if status == 'conflict':
                print(' REVIEW conflicting observed ports:', row['source'], row['local_port'])
                continue
            resolved_pair = reconcile_observed_link(
                api,
                link_data,
                by_pair,
                by_key,
                manual_ports,
                remote_identity=row.get("remote_identity"),
                source_iface=src_iface['id'], remote_device=remote_dev['id'] if dest_iface else None,
                remote_port=row['remote_port'], partial=bool(dest and dest not in known_sources),
            )
            if resolved_pair:
                observed_pairs.add(resolved_pair)
    if mark_stale:
        mark_missing_links_stale(
            api,
            docs,
            by_key,
            observed_pairs,
            max_age_hours=max_scan_age_hours,
        )

    print('NOTE: LLDP sync never deletes links or enables automation.')


def sync_config(api, docs, root):
    # NetBoxAPI requires verified HTTPS.
    devices = {}
    path = 'plugins/l2-topology/config-snapshots/'
    prepared = []
    for doc in docs:
        name = doc.get('identity', {}).get('inventory_name')
        if not name:
            raise ValueError('Normalized config missing identity.inventory_name')
        dev = ensure_device(api, name, devices)
        meta = doc.get('metadata', {})
        sha = meta.get('raw_sha256')
        if not sha or not re.fullmatch('[0-9a-f]{64}', sha):
            raise ValueError('Missing original RAW hash')
        folder = re.sub(r'[^a-zA-Z0-9_.-]', '_', name)
        if folder in ('.', '..'):
            raise ValueError('Invalid device folder')
        filename = Path(meta.get('source_snapshot', '')).name
        if not filename.endswith('.json'):
            raise ValueError('Missing source snapshot filename')
        source = json.loads((root / 'outputs/configs/raw' / folder / filename).read_text(encoding='utf-8'))
        raw = source['commands']['show running-config']
        if (source.get('inventory_name') != name or source.get('platform') != doc.get('platform')
                or source.get('collected_utc') != meta.get('collected_utc')
                or hashlib.sha256(raw.encode('utf-8')).hexdigest() != sha):
            raise ValueError('RAW and normalized snapshot do not match')
        ip = (dev.get('primary_ip4') or {}).get('address', '').split('/')[0]
        if source.get('management_ip') != ip:
            raise ValueError('Management IP mismatch for ' + name)
        normalized = sanitize_config(doc)
        prepared.append((name, {'device': dev['id'], 'source_hash': sha,
            'collected_at': to_timestamp(meta.get('collected_utc')), 'parser_schema': int(doc['schema_version']),
            'platform': doc['platform'], 'normalized': normalized, 'raw_config': raw}))
    for name, data in prepared:
        print(' CONFIG', name, data['source_hash'][:16], 'submit collection' if api.apply else 'validated locally')
        if api.apply:
            api.req(path, 'POST', data)
            api.counts['update'] += 1
        else:
            api.counts['unchanged'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path('.'))
    parser.add_argument('--kind', choices=['lldp', 'config', 'both'], default='both')
    parser.add_argument('--only-device', help='Run only one source device')
    parser.add_argument('--create-interfaces', action='store_true', help='Create missing NetBox interface records with type=other')
    parser.add_argument(
        '--mark-stale',
        action='store_true',
        help='Mark missing LLDP links stale only after complete fresh scans',
    )
    parser.add_argument(
        '--max-scan-age-hours',
        type=int,
        default=24,
    )
    parser.add_argument('--apply', action='store_true', help='Writes to NetBox; default is dry run')
    parser.add_argument('--confirm', default='', help='Required exact value IMPORT-L2 for --apply')
    args = parser.parse_args()
    if args.apply and args.confirm != 'IMPORT-L2':
        parser.error('--apply requires --confirm IMPORT-L2')
    if args.mark_stale and (
        args.only_device or args.kind == 'config'
    ):
        parser.error(
            '--mark-stale requires LLDP from multiple devices; '
            'do not use --only-device or --kind config'
        )

    if not 1 <= args.max_scan_age_hours <= 168:
        parser.error('--max-scan-age-hours must be 1..168')

    root = args.project_root.resolve()
    env_from_project(root / '.env')
    url, token = os.getenv('NETBOX_URL'), os.getenv('NETBOX_TOKEN')
    if not url or not token:
        parser.error('Set NETBOX_URL and NETBOX_TOKEN (or put them in project root .env)')
    api = NetBoxAPI(url, token, apply=args.apply)
    print('MODE:', 'APPLY' if args.apply else 'DRY RUN', '|', api.url)
    if args.kind in ('config', 'both') and api.url.startswith('http://'):
        print('WARNING: HTTP explicitly allowed; RAW and API token travel unencrypted on the trusted LAN.')
    if args.kind in ('lldp', 'both'):
        lldp = latest_docs(root / 'outputs/topology/observations')
        if args.only_device:
            lldp = [d for d in lldp if d.get('identity', {}).get('inventory_name') == args.only_device]
        if not lldp:
            parser.error('No normalized LLDP JSON found')
        sync_lldp(
            api,
            lldp,
            create_interfaces=args.create_interfaces,
            mark_stale=args.mark_stale,
            max_scan_age_hours=args.max_scan_age_hours,
        )
    if args.kind in ('config', 'both'):
        configs = latest_docs(root / 'outputs/configs/normalized')
        if args.only_device:
            configs = [d for d in configs if d.get('identity', {}).get('inventory_name') == args.only_device]
        if not configs:
            parser.error('No normalized configuration JSON found')
        sync_config(api, configs, root)
    print('SUMMARY', json.dumps(api.counts))
    print('DRY RUN ONLY: no NetBox writes' if not api.apply else 'APPLY finished; review NetBox records')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, OSError, KeyError) as e:
        print('ERROR:', e, file=sys.stderr)
        sys.exit(1)
