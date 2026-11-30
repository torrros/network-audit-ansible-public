#!/usr/bin/env python3
"""Discovery JSON -> NetBox v0.2.3. Read-only preflight by default.

Never configures switches. Writes only with --apply --confirm IMPORT.
All proposed writes are planned before the first POST. Not transactional.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / '.env')
except ImportError:
    # Lightweight fallback if python-dotenv is not installed.
    for line in (ROOT / '.env').read_text(encoding='utf-8').splitlines() if (ROOT / '.env').is_file() else []:
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        if k.strip() in ('NETBOX_TOKEN', 'NETBOX_URL'):
            os.environ.setdefault(k.strip(), v.strip().strip('"\''))

NETBOX_URL = os.getenv('NETBOX_URL', '').strip()
TOKEN = os.getenv('NETBOX_TOKEN', '').strip()
# Locally configured management networks: VLAN -> IPv4 prefix.
NETWORKS = {
    int(vlan): ipaddress.IPv4Network(prefix)
    for vlan, prefix in json.loads(
        os.getenv("MANAGEMENT_NETWORKS_JSON", "{}")
    ).items()
}

PROTECTED = set(json.loads(
    os.getenv("PROTECTED_DEVICES_JSON", "[]")
))

DEVICE_LOCATIONS = json.loads(
    os.getenv("DEVICE_LOCATIONS_JSON", "{}")
)

ROLES = {
    'access-switch': ('Access Switch', 'access-switch'),
    'distribution-switch': ('Distribution Switch', 'distribution-switch'),
}
OVERRIDES_PATH = ROOT / 'inputs' / 'device_overrides.json'
PAREN = re.compile(r'^\(([^()]+)\)')
PATHS = {
    'site_group': 'dcim/site-groups/', 'site': 'dcim/sites/',
    'location': 'dcim/locations/', 'manufacturer': 'dcim/manufacturers/',
    'device_type': 'dcim/device-types/', 'platform': 'dcim/platforms/',
    'role': 'dcim/device-roles/', 'device': 'dcim/devices/',
    'interface': 'dcim/interfaces/', 'vlan': 'ipam/vlans/',
    'prefix': 'ipam/prefixes/', 'ip': 'ipam/ip-addresses/',
}


class ImportErrorSafety(RuntimeError):
    pass


def ident(value):
    return value.get('id') if isinstance(value, dict) else value


def slug(value):
    return re.sub(r'[^a-z0-9-]+', '-', value.lower()).strip('-')


def hostname(raw):
    raw = str(raw or '').strip()
    match = PAREN.match(raw)
    return match.group(1).strip() if match else raw


def site_from_name(name):
    """Return explicitly configured location metadata."""
    item = DEVICE_LOCATIONS.get(name)

    fields = ("site", "site_name", "location", "location_name")

    if not isinstance(item, dict):
        return None

    if not all(
        isinstance(item.get(k), str) and item[k].strip()
        for k in fields
    ):
        return None

    return {k: item[k] for k in fields}



def identity(row):
    vendor = row.get('vendor')
    platform = row.get('platform') or ''
    model = str(row.get('model') or '').strip()
    sku = str(row.get('part_number') or '').strip().upper()
    firmware = str(row.get('firmware') or '')
    if vendor == 'HPE/Aruba':
        if not sku or not model:
            return None, 'Aruba model or part_number missing'
        os_name = ('Aruba AOS-CX', 'aruba-aos-cx') if platform == 'aruba_aoscx_candidate' or firmware.startswith('PL.10.') else ('ArubaOS-Switch', 'arubaos-switch')
        return {'maker': ('Aruba', 'aruba'), 'platform': os_name, 'model': model,
                'sku': sku, 'type_slug': slug(sku)}, None
    if vendor == 'D-Link':
        if not model:
            return None, 'D-Link model missing'
        return {'maker': ('D-Link', 'd-link'), 'platform': ('D-Link Legacy CLI', 'd-link-legacy'),
                'model': model, 'sku': sku, 'type_slug': slug(sku or model)}, None
    if vendor == 'Cisco':
        if not sku:
            return None, 'Cisco C3750 is a family; exact PID/SKU required'
        return {'maker': ('Cisco', 'cisco'), 'platform': ('Cisco IOS', 'cisco-ios'),
                'model': model or sku, 'sku': sku, 'type_slug': slug(sku)}, None
    return None, 'Manufacturer not recognized'


def load_overrides(path: Path) -> dict:
    """Explicit, reviewed facts; never infer exact Cisco SKU from family name."""
    if not path.is_file():
        return {}
    overrides = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(overrides, dict):
        raise ImportErrorSafety('Overrides must be a JSON object keyed by IPv4 address')
    for address, item in overrides.items():
        try:
            if ipaddress.ip_address(address).version != 4:
                raise ValueError()
        except ValueError:
            raise ImportErrorSafety(f'Invalid override IPv4: {address}')
        if not isinstance(item, dict) or not item.get('verified') is True:
            raise ImportErrorSafety(f'Override for {address} must have verified=true')
        if set(item) - {'verified', 'part_number', 'model', 'role'}:
            raise ImportErrorSafety(f'Unsupported override field for {address}')
        if item.get('role', 'access-switch') not in ROLES:
            raise ImportErrorSafety(f'Unsupported role for {address}')
        if item.get('part_number') and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{2,79}', item['part_number']):
            raise ImportErrorSafety(f'Invalid part_number for {address}')
        if 'model' in item and (not isinstance(item['model'], str) or not item['model'].strip()):
            raise ImportErrorSafety(f'Invalid model for {address}')
    return overrides


def prepare(source, overrides=None):
    if not isinstance(source, dict) or not isinstance(source.get('results'), list):
        raise ImportErrorSafety('Discovery JSON must contain results[]')
    rows = source['results']
    overrides = overrides or {}
    discovery_ips = {str(r.get('ip') or '') for r in rows}
    unknown_overrides = set(overrides) - discovery_ips
    if unknown_overrides:
        raise ImportErrorSafety(f'Overrides outside current discovery: {sorted(unknown_overrides)}')
    names = Counter(hostname(r.get('sysName') or r.get('hostname')) for r in rows)
    ips = Counter(str(r.get('ip') or '') for r in rows)
    eligible, review = [], []
    for r in rows:
        raw = str(r.get('sysName') or r.get('hostname') or '')
        name = hostname(raw)
        ip = str(r.get('ip') or '')
        problems = []
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version != 4:
                raise ValueError('Not IPv4')
        except ValueError:
            addr = None
            problems.append('Invalid IPv4')
        loc = site_from_name(name)
        if not loc:
            problems.append('Explicit device location is not configured')
        if not name:
            problems.append('Hostname missing')
        if name in PROTECTED:
            problems.append('Protected device')
        if names[name] > 1:
            problems.append('Duplicate normalized name within Discovery')
        if ips[ip] > 1:
            problems.append('Duplicate IP within Discovery')
        override = overrides.get(ip, {})
        if override and r.get('vendor') != 'Cisco':
            problems.append('Overrides currently supported only for Cisco')
        augmented = dict(r)
        if override and r.get('vendor') == 'Cisco':
            for field in ('part_number', 'model'):
                if override.get(field):
                    augmented[field] = override[field]
        # More than one physical Cisco PID means a probable stack/virtual chassis.
        # Do not treat multiple members as a single hardware Device Type.
        if r.get('vendor') == 'Cisco' and r.get('cisco_member_count', 0) > 1:
            problems.append('Multiple Cisco ENTITY-MIB member PIDs; model as Virtual Chassis after review')
        if r.get('vendor') == 'Cisco' and r.get('cisco_inventory_status') == 'truncated':
            problems.append('Cisco ENTITY-MIB output truncated; manual review')
        obj, err = identity(augmented)
        if err:
            problems.append(err)
        matches = [v for v, network in NETWORKS.items()
                   if addr is not None and addr in network
                   and addr not in (network.network_address, network.broadcast_address)]
        vlan = matches[0] if len(matches) == 1 else None
        if vlan is None:
            problems.append('IP outside or ambiguous within configured management networks')
        if r.get('snmp_status') != 'responding':
            problems.append('SNMP not responding')
        rec = {'ip': ip, 'raw_hostname': raw, 'name': name, 'where': loc, 'identity': obj,
               'mgmt_vlan': vlan, 'firmware': r.get('firmware'),
               'role': override.get('role', 'access-switch'),
               'role_override_verified': bool(override.get('verified') is True and 'role' in override),
               'issues': problems}
        (review if problems else eligible).append(rec)
    return eligible, review


class NetBoxAPI:
    def __init__(self, base_url, token, timeout=20):
        from urllib.parse import urlsplit
        from urllib.request import build_opener, HTTPRedirectHandler

        parsed = urlsplit(base_url)

        if (parsed.scheme != 'https' or not parsed.hostname
                or parsed.username or parsed.password
                or parsed.query or parsed.fragment):
            raise ImportErrorSafety("NetBox requires a valid HTTPS URL")

        if not token:
            raise ImportErrorSafety("NetBox API token is required")

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise ImportErrorSafety("API redirects are not allowed")

        self.opener = build_opener(NoRedirect())
        self.origin = (parsed.hostname, parsed.port or 443)
        self.url = base_url.rstrip('/') + '/api/'
        self.token = token
        self.timeout = timeout
        self.cache = {}

    def request(self, method, path, payload=None):
        from urllib.parse import urlsplit

        url = urljoin(self.url, path)
        parsed = urlsplit(url)

        if (parsed.scheme != 'https'
                or (parsed.hostname, parsed.port or 443) != self.origin
                or parsed.username or parsed.password):
            raise ImportErrorSafety("Unsafe NetBox API URL")
        headers = {'Authorization': f'Token {self.token}', 'Accept': 'application/json'}
        data = None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(payload).encode('utf-8')
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as f:
                raw = f.read()
                return json.loads(raw) if raw else {}
        except HTTPError as e:
            detail = e.read().decode('utf-8', 'replace')[:450]
            raise ImportErrorSafety(f'{method} {path}: HTTP {e.code}: {detail}') from e
        except (URLError, OSError) as e:
            raise ImportErrorSafety(f'{method} {path}: {e}') from e

    def all(self, kind):
        if kind in self.cache:
            return self.cache[kind]
        path = PATHS[kind] + '?' + urlencode({'limit': 100})
        result, visited = [], set()
        while path:
            if path in visited:
                raise ImportErrorSafety(f'Pagination loop: {kind}')
            visited.add(path)
            page = self.request('GET', path)
            if not isinstance(page, dict) or not isinstance(page.get('results'), list):
                raise ImportErrorSafety(f'Unexpected API data for {kind}')
            result.extend(page['results'])
            path = page.get('next')
        self.cache[kind] = result
        return result

    def create(self, kind, payload):
        return self.request('POST', PATHS[kind], payload)

    def patch(self, kind, id_, payload):
        return self.request('PATCH', f'{PATHS[kind]}{id_}/', payload)


class Planner:
    """Read-only planner, with symbolic refs for not-yet-created objects."""
    def __init__(self, api):
        self.api = api
        self.data = {kind: list(api.all(kind)) for kind in PATHS}
        self.actions = []
        self.conflicts = []
        self.next_virtual = -1

    def choose(self, kind, key, test, payload, compatible=None, *, create=True):
        matches = [r for r in self.data[kind] if test(r)]
        if len(matches) > 1:
            self.conflicts.append(f'{kind} {key}: multiple matches ({len(matches)})')
            return None
        if matches:
            item = matches[0]
            if compatible:
                issue = compatible(item)
                if issue:
                    self.conflicts.append(f'{kind} {key}: {issue}')
                    return None
            self.actions.append({'action': 'EXISTS', 'kind': kind, 'key': key, 'ref': item['id']})
            return item
        if not create:
            self.conflicts.append(f'{kind} {key}: missing and automatic creation prohibited')
            return None
        ref = self.next_virtual
        self.next_virtual -= 1
        item = {'id': ref, **payload}
        self.data[kind].append(item)
        self.actions.append({'action': 'CREATE', 'kind': kind, 'key': key, 'ref': ref, 'payload': payload})
        return item

    def issue(self, reason):
        self.conflicts.append(reason)

    def ip_owner(self, ip):
        """Return (device_name, interface_id, status) using both expanded and ID-only APIs."""
        bound = ip.get('assigned_object')
        if not ip.get('assigned_object_id') and not bound:
            return None, None, 'unassigned'
        object_type = ip.get('assigned_object_type')
        if isinstance(object_type, dict):
            object_type = object_type.get('value')
        if object_type and object_type != 'dcim.interface':
            return None, None, 'wrong_type'
        interface_id = ip.get('assigned_object_id') or ident(bound)
        matched = [i for i in self.data['interface'] if i.get('id') == interface_id]
        if len(matched) == 1:
            device_id = ident(matched[0].get('device'))
            device = next((d for d in self.data['device'] if d.get('id') == device_id), None)
            if device:
                return device.get('name'), interface_id, 'assigned'
        if isinstance(bound, dict):
            dev = bound.get('device')
            if isinstance(dev, dict) and dev.get('name'):
                return dev['name'], interface_id, 'assigned'
        return None, interface_id, 'unresolved'

    def build(self, records):
        # Verify all candidate name/IP ownership before generating writes.
        safe = []
        for item in records:
            name, addr = item['name'], f"{item['ip']}/{NETWORKS[item['mgmt_vlan']].prefixlen}"
            existing_names = [d for d in self.data['device'] if d.get('name') == name]
            existing_ips = [x for x in self.data['ip'] if not ident(x.get('vrf'))
                            and str(x.get('address', '')).split('/')[0] == item['ip']]
            issues = []
            if len(existing_names) > 1 or len(existing_ips) > 1:
                issues.append('ambiguous existing device name or IP')
            if name in PROTECTED or any(d.get('name') in PROTECTED for d in existing_names):
                issues.append('protected device')
            if existing_ips:
                if any(x.get('address') != addr for x in existing_ips):
                    issues.append('existing IP has a different prefix length')
                owner, iface_id, status = self.ip_owner(existing_ips[0])
                if owner and owner != name:
                    issues.append(f'IP belongs to device {owner}')
                elif status != 'assigned':
                    issues.append(f'IP ownership is {status}; no automatic reassignment')
                elif not existing_names:
                    issues.append('IP assigned to existing device but discovered name is new')
            if issues:
                self.issue(f'{name} / {addr}: {"; ".join(sorted(set(issues)))}')
            else:
                safe.append(item)

        if not safe:
            return
        group = self.choose('site_group', 'managed-network', lambda x: x.get('slug') == 'managed-network',
                            {'name': 'Managed Network', 'slug': 'managed-network'},
                            lambda x: 'name differs' if x.get('name') != 'Managed Network' else None)
        if not group:
            return
        for vid in sorted({r['mgmt_vlan'] for r in safe}):
            existing = [x for x in self.data['vlan'] if x.get('vid') == vid]
            global_vlan = [x for x in existing if not ident(x.get('group')) and not x.get('scope_id') and not x.get('site')]
            if existing and not global_vlan:
                self.issue(f'VLAN {vid}: exists only in non-global scope')
            else:
                self.choose('vlan', str(vid), lambda x, v=vid: x.get('vid') == v and not ident(x.get('group')) and not x.get('scope_id') and not x.get('site'),
                            {'name': f'MGMT{vid}', 'vid': vid, 'status': 'active'})
            prefix = str(NETWORKS[vid])
            self.choose('prefix', prefix, lambda x, p=prefix: x.get('prefix') == p and not ident(x.get('vrf')),
                        {'prefix': prefix, 'status': 'active'})
        for item in safe:
            role_slug = item['role']
            role_name, _ = ROLES[role_slug]
            role = self.choose('role', role_slug, lambda x, s=role_slug: x.get('slug') == s,
                               {'name': role_name, 'slug': role_slug, 'color': '9e9e9e'},
                               lambda x, n=role_name: 'role name differs' if x.get('name') != n else None)
            if role:
                self.device(item, group, role)

    def device(self, item, group, role):
        name = item['name']
        where = item['where']
        idn = item['identity']
        assert where and idn
        site = self.choose('site', where['site'], lambda x: x.get('slug') == where['site'],
                           {'name': where['site_name'], 'slug': where['site'], 'group': group['id'], 'status': 'active'},
                           lambda x: 'Site Group conflict' if ident(x.get('group')) != group['id'] else None)
        if not site:
            return
        loc = self.choose('location', f"{where['site']}/{where['location']}",
                          lambda x: x.get('slug') == where['location'] and ident(x.get('site')) == site['id'],
                          {'name': where['location_name'], 'slug': where['location'], 'site': site['id']})
        maker_n, maker_s = idn['maker']
        manufacturer = self.choose('manufacturer', maker_s, lambda x: x.get('slug') == maker_s,
                                    {'name': maker_n, 'slug': maker_s},
                                    lambda x: 'manufacturer name differs' if x.get('name') != maker_n else None)
        if not manufacturer or not loc:
            return
        plat_n, plat_s = idn['platform']
        platform = self.choose('platform', plat_s, lambda x: x.get('slug') == plat_s,
                               {'name': plat_n, 'slug': plat_s, 'manufacturer': manufacturer['id']},
                               lambda x: 'different manufacturer' if ident(x.get('manufacturer')) not in (None, manufacturer['id']) else None)
        dt_key = f"{maker_s}/{idn['type_slug']}"
        def type_conflict(x):
            if ident(x.get('manufacturer')) != manufacturer['id']:
                return 'manufacturer mismatch'
            if (x.get('part_number') or '').upper() != idn['sku']:
                return 'part_number mismatch'
            if x.get('model') != idn['model']:
                return f"model mismatch ({x.get('model')} vs {idn['model']})"
            return None
        # NetBox also enforces uniqueness of (manufacturer, model).
        # Existing types may use a manually assigned slug. Treat slug, model
        # and nonempty SKU matches as candidates, not as proof of identity.
        # choose() rejects ambiguous candidates and type_conflict() requires
        # matching model and SKU before reusing an existing ID.
        dtype = self.choose('device_type', dt_key,
                            lambda x: ident(x.get('manufacturer')) == manufacturer['id'] and (
                                x.get('slug') == idn['type_slug']
                                or str(x.get('model') or '').casefold() == idn['model'].casefold()
                                or (bool(idn['sku']) and (x.get('part_number') or '').upper() == idn['sku'])),
                            {'manufacturer': manufacturer['id'], 'slug': idn['type_slug'],
                             'model': idn['model'], 'part_number': idn['sku']}, type_conflict)
        if not platform or not dtype:
            return
        # Never change pre-existing device fields except an explicitly verified role override.
        existing_devices = [x for x in self.data['device'] if x.get('name') == name]
        change_role = False
        if existing_devices:
            dev = existing_devices[0]
            mismatch = []
            if ident(dev.get('role')) != role['id']:
                if item.get('role_override_verified') and name not in PROTECTED:
                    change_role = True
                else:
                    mismatch.append('Role')
            if ident(dev.get('site')) != site['id']:
                mismatch.append('Site')
            if ident(dev.get('device_type')) != dtype['id']:
                mismatch.append('Device Type')
            if ident(dev.get('location')) not in (None, loc['id']):
                mismatch.append('Location')
            if ident(dev.get('platform')) not in (None, platform['id']):
                mismatch.append('Platform')
            if mismatch:
                self.issue(f'{name}: existing device differs: {", ".join(mismatch)}')
                return
        dev = self.choose('device', name, lambda x: x.get('name') == name,
                          {'name': name, 'device_type': dtype['id'], 'role': role['id'],
                           'site': site['id'], 'location': loc['id'], 'platform': platform['id'],
                           'status': 'active', 'comments':
                           f"Original SNMP sysName: {item['raw_hostname']}\nFirmware observed: {item['firmware'] or 'unknown'}"})
        if not dev:
            return
        int_name = f"VLAN{item['mgmt_vlan']}"
        iface = self.choose('interface', f'{name}/{int_name}',
                            lambda x: ident(x.get('device')) == dev['id'] and x.get('name') == int_name,
                            {'device': dev['id'], 'name': int_name, 'type': 'virtual', 'enabled': True},
                            lambda x: 'interface type differs' if (x.get('type', {}).get('value') if isinstance(x.get('type'), dict) else x.get('type')) != 'virtual' else None)
        if not iface:
            return
        ip_addr = f"{item['ip']}/{NETWORKS[item['mgmt_vlan']].prefixlen}"
        prior = [x for x in self.data['ip'] if x.get('address') == ip_addr and not ident(x.get('vrf'))]
        if prior:
            ip_obj = prior[0]
            if ip_obj.get('assigned_object_type') != 'dcim.interface' or ip_obj.get('assigned_object_id') != iface['id']:
                self.issue(f'{name}: IP {ip_addr} already exists with a different assignment')
                return
            self.actions.append({'action': 'EXISTS', 'kind': 'ip', 'key': ip_addr, 'ref': ip_obj['id']})
        else:
            ip_obj = self.choose('ip', ip_addr,
                                 lambda x: x.get('address') == ip_addr and not ident(x.get('vrf')),
                                 {'address': ip_addr, 'status': 'active',
                                  'assigned_object_type': 'dcim.interface', 'assigned_object_id': iface['id']})
        if not ip_obj:
            return
        primary = ident(dev.get('primary_ip4'))
        if primary and primary != ip_obj['id']:
            self.issue(f'{name}: primary IPv4 already points to a different address')
        elif not primary:
            self.actions.append({'action': 'SET_PRIMARY', 'kind': 'device', 'key': name,
                                 'ref': dev['id'], 'payload': {'primary_ip4': ip_obj['id']}})
        else:
            self.actions.append({'action': 'EXISTS', 'kind': 'primary_ip4', 'key': name, 'ref': dev['id']})
        # Add mutation only after all device/IP checks have passed.
        if change_role:
            self.actions.append({'action': 'UPDATE_ROLE', 'kind': 'device', 'key': name,
                                 'ref': dev['id'], 'payload': {'role': role['id']}})


def resolve_ids(obj, refs):
    if isinstance(obj, list):
        return [resolve_ids(v, refs) for v in obj]
    if isinstance(obj, dict):
        return {k: resolve_ids(v, refs) for k, v in obj.items()}
    if type(obj) is int and obj < 0:
        if obj not in refs:
            raise ImportErrorSafety(f'Unresolved virtual ID {obj}')
        return refs[obj]
    return obj


def apply_plan(api, actions):
    """No rollback across REST calls; return per-action log and stop at first failure."""
    refs, log = {}, []
    for a in actions:
        kind, op = a['kind'], a['action']
        if op == 'EXISTS':
            log.append({'action': 'EXISTS', 'kind': kind, 'key': a['key']})
            continue
        try:
            payload = resolve_ids(a['payload'], refs)
            if op == 'CREATE':
                result = api.create(kind, payload)
                refs[a['ref']] = result['id']
            elif op in ('SET_PRIMARY', 'UPDATE_ROLE'):
                api.patch('device', resolve_ids(a['ref'], refs), payload)
            else:
                raise ImportErrorSafety(f'Unsupported action {op}')
            log.append({'action': 'DONE', 'operation': op, 'kind': kind, 'key': a['key']})
        except Exception as exc:
            log.append({'action': 'FAILED', 'operation': op, 'kind': kind,
                        'key': a['key'], 'error': str(exc)})
            return log, False
    return log, True


def save_report(report, name, out=None):
    out = out or ROOT / 'outputs'
    out.mkdir(parents=True, exist_ok=True)
    filename = out / f'{name}_{datetime.now(timezone.utc):%Y%m%d_%H%M%S_%f}.json'
    filename.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return filename


def main(argv=None):
    p = argparse.ArgumentParser(description='NetBox discovery importer v0.2.3 — dry-run by default')
    p.add_argument('--input', type=Path, help='Discovery JSON (latest selected by default)')
    p.add_argument('--url', default=NETBOX_URL, help='NetBox base URL (from .env)')
    p.add_argument('--overrides', type=Path, default=OVERRIDES_PATH,
                   help='Verified, optional device override JSON')
    p.add_argument('--report-dir', type=Path, default=ROOT / 'outputs')
    p.add_argument('--expected-plan', help='SHA-256 of reviewed import plan; required by UI')
    p.add_argument('--apply', action='store_true', help='Enable NetBox writes')
    p.add_argument('--confirm', default='', help='Must equal IMPORT when --apply is used')
    args = p.parse_args(argv)
    if args.apply and args.confirm != 'IMPORT':
        p.error('Write mode requires --apply --confirm IMPORT')
    if not TOKEN or not args.url:
        p.error('NETBOX_URL and NETBOX_TOKEN must be defined in project .env')
    if args.apply and not args.url.startswith('https://'):
        print('WARNING: NetBox token will be transmitted via HTTP. Use an approved secure tunnel or HTTPS.', file=sys.stderr)
    candidates = sorted((ROOT / 'outputs').glob('discovery_[0-9]*.json'), key=lambda f: f.stat().st_mtime)
    src = args.input or (candidates[-1] if candidates else None)
    if not src or not src.is_file():
        p.error('Discovery JSON not found; specify --input')
    try:
        data = json.loads(src.read_text(encoding='utf-8-sig'))
        overrides = load_overrides(args.overrides)
        eligible, review = prepare(data, overrides)
        api = NetBoxAPI(args.url, TOKEN)
        planner = Planner(api)
        planner.build(eligible)
        report = {'version': '0.2.3', 'mode': 'APPLY' if args.apply else 'DRY_RUN',
                  'input': str(src), 'overrides_file': str(args.overrides) if overrides else None, 'eligible_devices': len(eligible), 'review_devices': review,
                  'conflicts': planner.conflicts, 'actions': planner.actions,
                  'generated_utc': datetime.now(timezone.utc).isoformat()}
        report['plan_digest'] = hashlib.sha256(json.dumps(
            {k: report[k] for k in ('review_devices', 'conflicts', 'actions')},
            sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')).hexdigest()
        preview = save_report(report, 'netbox_preflight', args.report_dir)
        if args.expected_plan and report['plan_digest'] != args.expected_plan:
            print('Blocked: reviewed import plan changed; run preview again.')
            return 2
        counts = Counter(a['action'] for a in planner.actions)
        print(f'Input: {src.name} | eligible={len(eligible)} | review={len(review)} | conflicts={len(planner.conflicts)}')
        print('Plan:', ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
        print('Preflight report:', preview)
        for r in review:
            print(f"  REVIEW {r['ip']} {r['name']}: {'; '.join(r['issues'])}")
        for x in planner.conflicts:
            print('  CONFLICT:', x)
        if planner.conflicts:
            print('Blocked: conflicts exist; no writes allowed. Resolve conflicts and run again.')
            return 2
        if not args.apply:
            return 0
        journal, ok = apply_plan(api, planner.actions)
        result = save_report({'mode': 'APPLY', 'source_preflight': str(preview), 'success': ok,
                              'operations': journal}, 'netbox_apply', args.report_dir)
        print('Apply journal:', result)
        print('RESULT:', 'SUCCESS' if ok else 'PARTIAL FAILURE — inspect journal; rerun dry-run')
        return 0 if ok else 3
    except (ImportErrorSafety, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
