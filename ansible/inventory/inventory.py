#!/usr/bin/env python3
"""Read-only dynamic Ansible inventory of Aruba 2530 from NetBox.

Loads NETBOX_URL and NETBOX_TOKEN from the project-root .env.
Fails loudly if NetBox is unavailable; never silently returns an empty inventory.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request, urlopen

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
load_dotenv(ROOT / '.env')
from platform_registry import PLATFORMS, api_platform, safe_name
NETBOX_URL = os.getenv('NETBOX_URL', '').rstrip('/')
NETBOX_TOKEN = os.getenv('NETBOX_TOKEN', '')
KEY_FILE = os.getenv('ANSIBLE_SSH_KEY', str(Path.home() / '.ssh' / 'id_rsa'))
SSH_USER = os.getenv('ANSIBLE_SSH_USER', 'admin')
API_TIMEOUT = 15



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


def fetch_devices() -> list[dict]:
    if not NETBOX_URL or not NETBOX_TOKEN:
        raise RuntimeError(f'Missing NETBOX_URL or NETBOX_TOKEN in {ROOT / ".env"}')
    origin = https_origin(NETBOX_URL)
    opener = build_opener(NoRedirect())
    api_base = NETBOX_URL + '/api/'
    url = api_base + 'dcim/devices/?status=active&limit=100'
    devices = []
    seen = set()
    while url:
        if url in seen:
            raise RuntimeError('Pagination loop from NetBox API')
        seen.add(url)
        if https_origin(url) != origin:
            raise RuntimeError("Unsafe NetBox pagination URL")

        request = Request(url, headers={
            'Authorization': f'Token {NETBOX_TOKEN}',
            'Accept': 'application/json',
        })
        try:
            with opener.open(request, timeout=API_TIMEOUT) as response:
                page = json.load(response)
        except HTTPError as exc:
            raise RuntimeError(f'NetBox API HTTP {exc.code} requesting devices') from exc
        except (URLError, TimeoutError) as exc:
            raise RuntimeError(f'Cannot connect to NetBox API: {exc}') from exc
        if not isinstance(page, dict) or not isinstance(page.get('results'), list):
            raise RuntimeError('Unexpected NetBox API devices response')
        devices.extend(page['results'])
        next_url = page.get('next')
        url = urljoin(api_base, next_url) if next_url else None
    return devices


def is_aruba_2530(device: dict) -> bool:
    return api_platform(device) == 'aruba_aoss'


def get_ip(device: dict) -> str | None:
    ip_obj = device.get('primary_ip4') or device.get('primary_ip')
    if not isinstance(ip_obj, dict) or not ip_obj.get('address'):
        return None
    try:
        addr = ipaddress.ip_interface(ip_obj['address']).ip
        return str(addr) if addr.version == 4 else None
    except ValueError:
        return None


def build_inventory() -> dict:
    inventory = {'aruba_2530': {'hosts': []}, 'aruba_6000': {'hosts': []},
                 'aruba_switches': {'hosts': []},  # legacy AOS-S-only alias
                 'cisco_2960': {'hosts': []},
                 '_meta': {'hostvars': {}}}
    for device in fetch_devices():
        platform = api_platform(device)
        if not platform:
            continue
        profile = PLATFORMS[platform]
        name = device.get('name')
        ip = get_ip(device)
        if not safe_name(name, platform) or not ip:
            print(f'WARNING: unsupported name/primary IPv4: device {device.get("id")}', file=sys.stderr)
            continue
        if name in inventory['_meta']['hostvars']:
            raise RuntimeError(f'Duplicate device name in NetBox inventory: {name}')
        inventory[profile['group']]['hosts'].append(name)
        if platform == 'aruba_aoss':
            inventory['aruba_switches']['hosts'].append(name)
        inventory['_meta']['hostvars'][name] = {
            'ansible_host': ip,
            'ansible_user': SSH_USER,
            'ansible_connection': 'ansible.netcommon.network_cli',
            'ansible_network_os': profile['network_os'],
            'netbox_device_id': device.get('id'),
            'netbox_model': device['device_type'].get('model'),
            'netbox_site': (device.get('site') or {}).get('slug'),
        }
        if platform == 'cisco_ios':
            # C1 metadata only; credentials resolved locally by Bootstrap.
            inventory['_meta']['hostvars'][name]['ansible_network_cli_ssh_type'] = 'paramiko'
        else:
            inventory['_meta']['hostvars'][name]['ansible_ssh_private_key_file'] = KEY_FILE
    return inventory


def main() -> int:
    try:
        inventory = build_inventory()
    except (RuntimeError, ValueError) as exc:
        print(f'INVENTORY ERROR: {exc}', file=sys.stderr)
        return 1
    if len(sys.argv) == 3 and sys.argv[1] == '--host':
        print(json.dumps(inventory['_meta']['hostvars'].get(sys.argv[2], {})))
    else:
        print(json.dumps(inventory, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
