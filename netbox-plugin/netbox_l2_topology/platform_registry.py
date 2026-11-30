"""Shared platform classification and capability registry (no Django dependency)."""
import re

# C1 pilot: exact IP/name pairs, never a subnet or model-wide grant.
# Explicitly approved Cisco devices.
# Empty by default; configure locally through the environment.
import os
import json
import ipaddress


def load_cisco_scope():
    data = json.loads(os.environ.get("CISCO_PILOT_JSON", "{}"))

    if not isinstance(data, dict):
        raise ValueError("CISCO_PILOT_JSON must be an object")

    result = {}

    for ip, name in data.items():
        ip = str(ipaddress.IPv4Address(ip))

        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name
        ):
            raise ValueError("Invalid device name")

        result[ip] = name

    return result


CISCO_PILOT = load_cisco_scope()
CISCO_ROLES = {'access-switch', 'distribution-switch'}


def cisco_scope(name, ip, role):
    return (isinstance(ip, str) and name is not None
            and CISCO_PILOT.get(ip.split('/')[0]) == name and role in CISCO_ROLES)

PLATFORMS = {
    'aruba_aoss': dict(group='aruba_2530', network_os='arubanetworks.aos_switch.arubaoss',
                       schema=1, config_playbook='02_collect_configs.yml', lldp_playbook='03_collect_lldp_aoss_bulk.yml',
                       bootstrap=True, bootstrap_apply=True, collect_config=True, collect_lldp=True, vlan_preview=True, vlan_check=True, vlan_execution=True),
    'aruba_aoscx': dict(group='aruba_6000', network_os='arubanetworks.aoscx.aoscx',
                        schema=2, config_playbook='02_collect_configs_aoscx.yml', lldp_playbook='03_collect_lldp_aoscx.yml',
                        bootstrap=True, bootstrap_apply=True, collect_config=True, collect_lldp=True, vlan_preview=True, vlan_check=True, vlan_execution=True),
    'cisco_ios': dict(group='cisco_2960', network_os='cisco.ios.ios',
                      schema=3, config_playbook='02_collect_configs_cisco.yml', lldp_playbook=None,
                      bootstrap=True, bootstrap_apply=False, collect_config=True,
                      collect_lldp=False, vlan_preview=False, vlan_check=False, vlan_execution=False),
}
PLATFORM_LABELS = {'aruba_aoss': 'Aruba 2530 (AOS-S)', 'aruba_aoscx': 'Aruba 6000 (AOS-CX)',
                   'cisco_ios': 'Cisco IOS (2960 pilot)', 'other': 'Other / unsupported'}


def platform_label(platform):
    return PLATFORM_LABELS.get(platform or 'other', PLATFORM_LABELS['other'])


RESERVED = {'all', 'ungrouped', 'localhost', 'aruba_2530', 'aruba_6000', 'aruba_switches', 'cisco_2960'}


def classify(maker, slug, platform_name, model):
    maker, slug = str(maker or '').lower(), str(slug or '').lower()
    model = str(model or '').strip()
    if (maker in {'hp', 'hpe', 'aruba'} and slug == 'arubaos-switch'
            and re.match(r'(?i)^(?:(?:HP|HPE|Aruba|ProCurve)\s+)*2530(?:\b|[-_])', model)):
        return 'aruba_aoss'
    if (maker in {'hp', 'hpe', 'aruba', 'hewlett-packard-enterprise'}
            and re.sub(r'[^a-z0-9]', '', str(platform_name or '').lower())
                in {'arubaaoscx', 'aoscx', 'arubaoscx'}
            and re.match(r'(?i)^(?:(?:HP|HPE|Aruba|CX|AOS-CX)\s+)*6000(?:\b|[-_])', model)):
        return 'aruba_aoscx'
    if maker == 'cisco' and slug == 'cisco-ios' and re.fullmatch(r'WS-C2960(?:-[A-Z0-9]+)+', model, re.I):
        return 'cisco_ios'
    return ''


def safe_name(name, platform):
    return (isinstance(name, str) and name not in RESERVED
            and bool(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}' if platform == 'aruba_aoss'
                                  else r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name)))


def api_platform(device):
    kind = device.get('device_type') or {}
    platform = device.get('platform') or {}
    maker = kind.get('manufacturer') or {}
    if not all(isinstance(v, dict) for v in (kind, platform, maker)):
        return ''
    value = classify(maker.get('slug'), platform.get('slug'), platform.get('name'), kind.get('model'))
    if value == 'cisco_ios':
        role = device.get('role') or device.get('device_role') or {}
        ip = device.get('primary_ip4') or {}
        status = device.get('status') or {}
        if (not isinstance(role, dict) or not isinstance(ip, dict) or not isinstance(status, dict)
                or status.get('value') != 'active'
                or not cisco_scope(device.get('name'), ip.get('address'), role.get('slug'))):
            return ''
    return value


def model_platform(device):
    if not device.platform:
        return ''
    value = classify(device.device_type.manufacturer.slug, device.platform.slug,
                     device.platform.name, device.device_type.model)
    if value == 'cisco_ios':
        role = getattr(device, 'role', None) or getattr(device, 'device_role', None)
        ip = getattr(device, 'primary_ip4', None)
        if device.status != 'active' or not cisco_scope(device.name, str(ip.address) if ip else None, getattr(role, 'slug', None)):
            return ''
    return value


def capable(device, operation):
    platform = model_platform(device)
    if platform == 'cisco_ios' and operation == 'collect_config' and device.device_type.model != 'WS-C2960-24TT-L':
        return False
    return bool(device.status == 'active' and device.primary_ip4_id and platform
                and safe_name(device.name, platform) and PLATFORMS[platform].get(operation))
