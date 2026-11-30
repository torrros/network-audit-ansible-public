"""Pure transformation helpers: no Django or NetBox dependency."""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path


def digest(*values):
    return hashlib.sha256('|'.join(map(str, values)).encode('utf-8')).hexdigest()


def to_timestamp(s):
    if not s:
        raise ValueError('Missing collection timestamp')
    return datetime.fromisoformat(s.replace('Z', '+00:00')).astimezone(timezone.utc).isoformat()


def latest_files(directory: Path):
    """Latest JSON, not latest YAML; files are lexicographically timestamp-named."""
    return sorted(max(files) for _, files in sorted(
        ((folder, list(folder.glob('*.json'))) for folder in directory.iterdir() if folder.is_dir()),
        key=lambda x: str(x[0])) if files)


def latest_docs(path: Path):
    if not path.is_dir():
        return []
    result = []
    for f in latest_files(path):
        with f.open(encoding='utf-8') as stream:
            result.append(json.load(stream))
    return result


def identity_key(obs):
    ips = [str(x) for x in (obs.get('management_ips') or []) if x]
    if ips:
        return 'ip:' + str(ipaddress.ip_address(ips[0]))
    chassis = (obs.get('chassis_id') or '').strip().lower()
    if chassis and '...' not in chassis:
        return 'chassis:' + re.sub(r'[^0-9a-z._-]', '', chassis)
    name = (obs.get('sys_name') or '').strip().lower()
    if name and '...' not in name:
        return 'name:' + name
    return ''


def device_index(docs):
    by_name, by_ip = {}, {}
    for d in docs:
        ident = d['identity']
        name = str(ident['inventory_name'])
        by_name[name.casefold()] = name
        if ident.get('management_ip'):
            ip = ident['management_ip']
            if ip in by_ip and by_ip[ip] != name:
                raise ValueError(f'Duplicate management IP {ip}: {by_ip[ip]} and {name}')
            by_ip[ip] = name
    return by_name, by_ip


def matched_remote(obs, by_name, by_ip):
    """Resolve only devices actively covered by current Aruba 2530 scan."""
    for ip in obs.get('management_ips', ()):
        if ip in by_ip:
            return by_ip[ip]
    for name in (obs.get('resolved_device'), obs.get('sys_name')):
        if name and name.casefold() in by_name:
            return by_name[name.casefold()]
    return None


def resolve_catalog_remote(obs, names, ips):
    """Resolve against all visible NetBox devices. Ambiguity is not absence."""
    advertised = set(obs.get('management_ips') or [])
    ip_matches = set().union(*(ips.get(ip, set()) for ip in advertised))
    name = (obs.get('sys_name') or '').strip().casefold()
    name_matches = names.get(name, set())
    if len(ip_matches) > 1 or len(name_matches) > 1:
        return None, True
    if ip_matches:
        if name_matches and ip_matches != name_matches:
            return None, True
        return next(iter(ip_matches)), False
    if advertised and name_matches:
        # A known name with a different advertised address needs review.
        return None, True
    return (next(iter(name_matches)), False) if name_matches else (None, False)


def parse_edges(docs, *, catalog=None):
    """Keep a directed observation and calculate an undirected edge identity.

    Uncertain records can be retained as observations. No review-only item
    becomes a link unless the remote device was positively resolved.
    """
    by_name, by_ip = device_index(docs)
    platforms = {d['identity']['inventory_name']: d.get('platform', 'aruba_aoss') for d in docs}
    names, ips, duplicate_names = {}, {}, set()
    if catalog is not None:
        for dev in catalog:
            folded = dev['name'].casefold()
            if folded in names:
                duplicate_names.add(folded)
            names.setdefault(folded, set()).add(dev['name'])
            if dev.get('management_ip'):
                ips.setdefault(dev['management_ip'], set()).add(dev['name'])
            platforms.setdefault(dev['name'], dev.get('platform', 'other'))
    edges = {}
    observations = []
    for doc in docs:
        source = doc['identity']['inventory_name']
        when = to_timestamp(doc['collected_utc'])
        # Cisco can advertise two remote records on the same local Aruba
        # port. The discarded 'local chassis' duplicate may have the mgmt IP
        # absent from the MAC-based record; reuse only an exact port match.
        duplicate_ips = {}
        for other in doc.get('observations', []):
            if (other.get('selection') != 'excluded' or not other.get('management_ips')
                    or other.get('reason') == 'self_seen'):
                continue
            k = (str(other.get('local_port')), str(other.get('remote_port_canonical') or ''))
            duplicate_ips.setdefault(k, set()).update(other.get('management_ips') or [])
        for original_obs in doc.get('observations', []):
            obs = dict(original_obs)
            if not obs.get('management_ips'):
                k = (str(obs.get('local_port')), str(obs.get('remote_port_canonical') or ''))
                possible_ips = duplicate_ips.get(k, set())
                if len(possible_ips) == 1:
                    obs['management_ips'] = sorted(possible_ips)
                    obs['ip_enriched_from_duplicate'] = True
            if obs.get('selection') == 'excluded' or obs.get('reason') == 'ambiguous_remote_port':
                continue
            port = str(obs.get('local_port') or '').strip()
            remote_port = str(obs.get('remote_port_canonical') or obs.get('remote_port_id') or '').strip()
            key = identity_key(obs)
            if catalog is None:
                target = matched_remote(obs, by_name, by_ip)
            else:
                target, ambiguous = resolve_catalog_remote(obs, names, ips)
                if ambiguous or (target and target.casefold() in duplicate_names):
                    print(' REVIEW ambiguous LLDP identity:', source, port)
                    continue
                if target == source:
                    continue
            if not key and not target:
                continue
            if not port or not remote_port or '...' in remote_port:
                continue  # truncated remote ports cannot safely form links
            if platforms[source] == 'aruba_aoscx' and not re.fullmatch(r'[1-9]\d*/[1-9]\d*/[1-9]\d*', port):
                continue
            if target:
                pattern = {'aruba_aoss': r'\d+', 'aruba_aoscx': r'[1-9]\d*/[1-9]\d*/[1-9]\d*',
                           'cisco_ios': r'(?:gi|te|fa|eth)\d+(?:/\d+)+',
                           'other': r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,79}'}.get(platforms[target])
                if pattern is None or not re.fullmatch(pattern, remote_port, re.I):
                    print(' REVIEW unsupported remote port:', source, port)
                    continue
            capabilities = set(obs.get('capabilities_enabled') or [])
            if capabilities and 'bridge' not in capabilities and not target:
                continue  # router-only and AP-only neighbors are not L2 switches
            if obs.get('selection') != 'candidate' and not target:
                # Preserve a bridge-capable neighbor with a management IP as an
                # unconfirmed placeholder even if the earlier parser said review.
                if 'bridge' not in capabilities or not obs.get('management_ips'):
                    continue
            target_ident = f'd:{target.casefold()}:{remote_port}' if target else f'e:{key}:{remote_port}'
            source_ident = f'd:{source.casefold()}:{port}'
            if source_ident == target_ident or target == source:
                continue
            pair = tuple(sorted((source_ident, target_ident)))
            pkey = digest(*pair)
            row = {
                'key': pkey, 'pair': pair, 'source': source, 'local_port': port,
                'remote_device': target, 'remote_port': remote_port,
                'remote_identity': key, 'remote_label': (obs.get('sys_name') or obs.get('chassis_id') or key),
                'remote_ip': next(iter(obs.get('management_ips') or []), None),
                'remote_platform': platforms.get(target),
                'platform_hint': (obs.get('system_description') or '')[:64],
                'collected_at': when,
                'obs': obs,
            }
            observations.append(row)
            if pkey not in edges:
                edges[pkey] = {'pair': pair, 'observations': []}
            edges[pkey]['observations'].append(row)
    endpoint_edges = {}
    for pkey, item in edges.items():
        for endpoint in item['pair']:
            # Also detect two observed sources claiming the same unresolved
            # remote physical port. Distinct ports on one device remain valid.
            endpoint_edges.setdefault(endpoint, set()).add(pkey)
    for pkey, item in edges.items():
        conflicting = any(len(endpoint_edges.get(endpoint, ())) > 1 for endpoint in item['pair'])
        if conflicting:
            item['status'] = 'conflict'
        else:
            item['status'] = 'verified' if len({r['source'] for r in item['observations']}) > 1 else 'candidate'
    return observations, edges


SAFE_IDENTITY = {'inventory_name', 'hostname', 'management_ip', 'model', 'firmware', 'serial'}
SAFE_MANAGEMENT = {'default_gateway', 'ssh_login', 'telnet_enabled', 'web_management_enabled',
                   'primary_vlan', 'management_vlan', 'ssh_filetransfer', 'max_vlans',
                   'tftp_client_enabled', 'unsupported_transceiver_allowed'}
SAFE_SECTIONS = ('vlans', 'interfaces', 'dhcp_snooping', 'spanning_tree',
                 'loop_protect', 'port_security', 'arp_protect', 'mac_security',
                 'time', 'syslog', 'device_profiles', 'activate')


def sanitize_config(doc):
    """Explicit allowlist; no raw commands, SNMP strings, passwords, diagnostics.

    This is ACTUAL state. Do not auto-reconcile it into desired VLANs in NetBox.
    """
    if (doc.get('platform'), doc.get('schema_version')) == ('cisco_ios', 3):
        # Exact schema allowlist, including nested field validation. Never
        # send metadata, raw command outputs or unknown parser fields.
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox-plugin/netbox_l2_topology'))
        from config_schema import CISCO_SCHEMA, validate_cisco
        result = {k: doc[k] for k in CISCO_SCHEMA if k in doc}
        return validate_cisco(result)
    if (doc.get('platform'), doc.get('schema_version')) not in (('aruba_aoss', 1), ('aruba_aoscx', 2)):
        raise ValueError('Unsupported parsed configuration')
    ident = doc.get('identity') or {}
    result = {
        'schema_version': doc.get('schema_version'),
        'platform': doc['platform'],
        'identity': {k: ident.get(k) for k in SAFE_IDENTITY if k in ident},
        'management': {k: doc.get('management', {}).get(k) for k in SAFE_MANAGEMENT if k in doc.get('management', {})},
        'parse_stats': {k: v for k, v in (doc.get('parse_stats') or {}).items()
                        if k in ('recognized_statements', 'unsupported_statements', 'command_statements')},
    }
    for section in SAFE_SECTIONS:
        if section in doc:
            result[section] = doc[section]
    # Only aggregate SNMP metadata: never community names, contact or location.
    snmp = doc.get('snmp') or {}
    safe_snmp = {}
    count = snmp.get('community_count')
    if type(count) is int and count >= 0:
        safe_snmp['community_count'] = count
    privileges = snmp.get('community_privileges')
    allowed = {'operator', 'manager', 'unspecified',
               'operator_unrestricted', 'manager_unrestricted', 'unspecified_unrestricted'}
    if isinstance(privileges, list) and all(isinstance(v, str) and v in allowed for v in privileges):
        safe_snmp['community_privileges'] = privileges
    if safe_snmp:
        result['snmp'] = safe_snmp
    return result


def config_key(doc):
    s = doc.get('metadata', {}).get('raw_sha256')
    return s if s and re.fullmatch('[0-9a-f]{64}', s) else digest(json.dumps(sanitize_config(doc), sort_keys=True))
