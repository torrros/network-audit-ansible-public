"""Conservative validation of observed Aruba 2530 VLAN membership."""
import ipaddress
import re


def valid_vid(v):
    return type(v) is int and 1 <= v <= 4094


def physical_port(v):
    return isinstance(v, str) and bool(re.fullmatch(r'[1-9][0-9]{0,2}', v))


def cx_port(v):
    return isinstance(v, str) and bool(re.fullmatch(r'1/1/(?:[1-9]|[1-9][0-9])', v))


def preview_port(v):
    return physical_port(v) or cx_port(v)


def doc_port(doc, v):
    return cx_port(v) if doc.get('platform') == 'aruba_aoscx' else physical_port(v)


def port_key(port):
    return tuple(map(int, port.split('/')))


def membership_errors(doc, *, allow_cx=False):
    """Check both representations; never fill in missing memberships."""
    errors = []
    vlans, interfaces = doc.get('vlans'), doc.get('interfaces')
    if not isinstance(vlans, dict) or not vlans or not isinstance(interfaces, dict) or not interfaces:
        return ['Missing VLAN/interface tables']
    cx = allow_cx and doc.get('platform') == 'aruba_aoscx'
    reverse = {p: {'tagged': set(), 'untagged': set()} for p in interfaces}
    for key, vlan in vlans.items():
        if not isinstance(key, str) or not key.isascii() or not key.isdigit() or len(key) > 4 or not valid_vid(int(key)) or str(int(key)) != key or not isinstance(vlan, dict):
            errors.append('Invalid VLAN record')
            continue
        for mode in ('tagged', 'untagged'):
            members = vlan.get(mode + '_ports')
            if not isinstance(members, list) or any(not cx_port(p) if cx else type(p) is not int or not physical_port(str(p)) for p in members):
                errors.append(f'VLAN {key}: invalid {mode} ports')
                continue
            if len(set(members)) != len(members):
                errors.append(f'VLAN {key}: duplicate {mode} ports')
            for p in members:
                if str(p) not in reverse:
                    errors.append(f'VLAN {key}: port {p} missing from interfaces')
                else:
                    reverse[str(p)][mode].add(int(key))
    for port, iface in interfaces.items():
        if not (cx_port(port) if cx else physical_port(port)) or not isinstance(iface, dict):
            errors.append('Unsupported interface identifier')
            continue
        tagged = iface.get('tagged_vlans')
        untagged = iface.get('untagged_vlan')
        if not isinstance(tagged, list) or any(not valid_vid(v) for v in tagged) or ('untagged_vlan' not in iface) or (untagged is not None and not valid_vid(untagged)):
            errors.append(f'Port {port}: invalid VLAN membership')
            continue
        actual = reverse[port]
        if len(actual['untagged']) > 1:
            errors.append(f'Port {port}: multiple untagged VLANs')
        if actual['tagged'] & actual['untagged'] or untagged in tagged:
            errors.append(f'Port {port}: tagged and untagged in same VLAN')
        if len(tagged) != len(set(tagged)) or set(tagged) != actual['tagged'] or ({untagged} if untagged is not None else set()) != actual['untagged']:
            errors.append(f'Port {port}: VLAN/interface representations disagree')
        if any(str(v) not in vlans for v in tagged + ([untagged] if untagged is not None else [])):
            errors.append(f'Port {port}: references missing VLAN')
        if cx:
            if iface.get('membership_known') is not True:
                errors.append(f'Port {port}: unknown membership')
                continue
            mode = iface.get('l2_mode')
            if mode == 'access':
                if not valid_vid(untagged) or tagged or iface.get('native_vlan') is not None or iface.get('trunk_allowed_all') is not None:
                    errors.append(f'Port {port}: invalid CX access configuration')
            elif mode == 'trunk':
                native, nt = iface.get('native_vlan'), iface.get('native_tagged')
                all_allowed, allowed = iface.get('trunk_allowed_all'), iface.get('allowed_vlans')
                if (not valid_vid(native) or type(nt) is not bool or type(all_allowed) is not bool
                        or not isinstance(allowed, list) or any(not valid_vid(v) for v in allowed)
                        or len(set(allowed)) != len(allowed) or (all_allowed and allowed)):
                    errors.append(f'Port {port}: incomplete CX trunk policy')
                    continue
                available = {int(v) for v in vlans if isinstance(v, str) and v.isascii() and v.isdigit()}
                effective = available if all_allowed else available & set(allowed)
                if (native not in effective or untagged != (None if nt else native)
                        or set(tagged) != effective - (set() if nt else {native})):
                    errors.append(f'Port {port}: CX trunk policy disagrees with membership')
            else:
                errors.append(f'Port {port}: unsupported CX mode')
    return errors


def cx_supported(device, doc):
    return (device.get('active') is True
            and device.get('platform') == 'aruba-aos-cx'
            and device.get('manufacturer') in ('aruba', 'hp', 'hpe', 'hewlett-packard-enterprise')
            and bool(re.match(r'(?i)^(?:(?:HP|HPE|Aruba|CX|AOS-CX)\s+)*6000(?:\b|[-_])', device.get('model', '')))
            and doc.get('platform') == 'aruba_aoscx' and doc.get('schema_version') == 2
            and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,79}', doc.get('identity', {}).get('firmware') or '')))


def supported(device, doc):
    return (device.get('active') is True and device.get('platform') == 'arubaos-switch'
            and device.get('manufacturer') in ('aruba', 'hp', 'hpe')
            and bool(re.match(r'(?i)^(?:(?:HP|HPE|Aruba|ProCurve)\s+)*2530(?:\b|[-_])', device.get('model', '')))
            and doc.get('platform') == 'aruba_aoss' and doc.get('schema_version') == 1
            and bool(re.fullmatch(r'(?:YA|YB)\.16\.(?:10|11)\.\d+', doc.get('identity', {}).get('firmware') or '')))


def protected_vlans(device, doc):
    """Protect all L3 VLANs and explicitly configured management/primary VLANs."""
    protected = set()
    management = doc.get('management', {})
    for key in ('management_vlan', 'primary_vlan'):
        if valid_vid(management.get(key)):
            protected.add(management[key])
    ip = ipaddress.ip_address(device['ip'])
    matches = 0
    for key, vlan in doc['vlans'].items():
        address = vlan.get('ip_address')
        if address or vlan.get('ip_assignment') in ('static', 'dhcp-bootp', 'dhcp'):
            protected.add(int(key))
        if address and ipaddress.ip_interface(address).ip == ip:
            matches += 1
    if matches != 1:
        raise ValueError('Management IP is not mapped to an observed static VLAN')
    return protected


def snapshot_errors(device, snap, *, preview=False):
    if not snap:
        return ['Missing configuration snapshot']
    doc = snap.get('normalized')
    if not isinstance(doc, dict):
        return ['Invalid normalized configuration']
    errors = []
    cx = preview and cx_supported(device, doc)
    if not (cx or supported(device, doc)):
        errors.append('Unsupported platform/model/firmware or inactive device')
    expected = ('aruba_aoscx', 2) if cx else ('aruba_aoss', 1)
    if (snap.get('platform'), snap.get('parser_schema')) != expected:
        errors.append('Unsupported snapshot schema')
    if snap.get('raw_available') is not True or not re.fullmatch(r'[0-9a-f]{64}', snap.get('source_hash') or ''):
        errors.append('Missing RAW backup or valid SHA-256')
    if doc.get('parse_stats', {}).get('unsupported_statements') != 0:
        errors.append('Incomplete parser coverage')
    identity = doc.get('identity', {})
    if identity.get('inventory_name') != device.get('name') or not device.get('ip') or identity.get('management_ip') != device.get('ip'):
        errors.append('Snapshot/device identity mismatch')
    if not identity.get('hostname'):
        errors.append('Missing observed hostname')
    errors.extend(membership_errors(doc, allow_cx=cx))
    if not errors:
        try:
            protected_vlans(device, doc)
        except (ValueError, KeyError):
            errors.append('Management VLAN cannot be established')
    return errors
