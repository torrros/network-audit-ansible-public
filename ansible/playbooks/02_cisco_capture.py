#!/usr/bin/env python3
"""C2 standalone read-only capture. No NetBox writes or CLI configuration."""
import argparse
import importlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'netbox_l2_sync'))
sys.path.insert(0, str(ROOT / 'ansible/inventory'))
from collect_worker import run_process
from inventory import build_inventory
from parsers.cisco_ios import parse_snapshot
bootstrap = importlib.import_module('01_bootstrap_cisco')
common = bootstrap.common


def capture(ip):
    name = bootstrap.TARGETS[ip]
    inv = build_inventory()
    host = dict(inv['_meta']['hostvars'][name])
    if (name not in inv['cisco_2960']['hosts'] or host['ansible_host'] != ip
            or host['ansible_user'] != common.SSH_USER
            or host['ansible_network_os'] != 'cisco.ios.ios'):
        raise ValueError('Inventory identity mismatch')
    client, password = common.connect_password_verified(ip)
    try:
        session = bootstrap.lldp.Session(client, name)
        version = bootstrap.parse_version(bootstrap.lldp.identity(session, ip))
        if version['model'] != host['netbox_model']:
            raise ValueError('Model mismatch')
        bootstrap.lldp.capture(session, ip)
    finally:
        client.close()
    host['ansible_password'] = password
    host['ansible_ssh_private_key_file'] = None
    host['ansible_paramiko_look_for_keys'] = False
    playbook = shutil.which('ansible-playbook')
    if not playbook:
        raise ValueError('Ansible not installed')
    dest = ROOT / 'outputs' / 'cisco-c2' / name
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    if dest.stat().st_mode & 0o077:
        raise ValueError('Output directory not private')
    with tempfile.TemporaryDirectory(prefix='c2-', dir='/tmp') as tmp:
        folder = Path(tmp)
        inventory = folder / 'inventory.json'
        inventory.write_text(json.dumps({'all': {'children': {'cisco_2960': {'hosts': {name: host}}}}}))
        inventory.chmod(0o600)
        env = dict(os.environ, ANSIBLE_HOST_KEY_CHECKING='True',
                   ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False', ANSIBLE_HOST_KEY_AUTO_ADD='False',
                   ANSIBLE_PARAMIKO_LOOK_FOR_KEYS='False', ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko',
                   ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=str(folder / 'pc'),
                   ANSIBLE_LOCAL_TEMP=str(folder / 'local'), ANSIBLE_LOG_PATH='/dev/null',
                   ANSIBLE_DEBUG='False', ANSIBLE_DISPLAY_ARGS_TO_STDOUT='False',
                   ANSIBLE_PERSISTENT_LOG_MESSAGES='False')
        run_process([playbook, '-i', str(inventory), str(ROOT / 'ansible/playbooks/02_collect_configs_cisco.yml'),
                     '-e', json.dumps({'snapshot_root': tmp})], timeout=300, env=env)
        files = list((folder / name).glob('*.json'))
        if len(files) != 1:
            raise ValueError('Exactly one new capture required')
        raw = files[0]
        source = json.loads(raw.read_text())
        if (source.get('inventory_name'), source.get('management_ip'), source.get('netbox_model')) != (name, ip, version['model']):
            raise ValueError('Capture identity mismatch')
        # Preserve the original even when the parser refuses incomplete evidence.
        target = Path(tempfile.mkdtemp(prefix='capture-', dir=dest))
        saved = target / 'raw.json'
        shutil.copyfile(raw, saved)
        saved.chmod(0o600)
        doc = parse_snapshot(saved)
        normalized = target / 'normalized.json'
        normalized.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + '\n')
        normalized.chmod(0o600)
        return doc, normalized


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('ip', choices=sorted(bootstrap.TARGETS))
    args = p.parse_args()
    os.umask(0o077)
    try:
        doc, path = capture(args.ip)
        print('OK', doc['identity']['inventory_name'], 'VLANs:', len(doc['vlans']),
              'ports:', len(doc['interfaces']), 'startup:', doc['management']['startup_state'])
        print('Private normalized capture:', path)
        return 0
    except Exception as exc:
        print('BLOCKED:', type(exc).__name__, '; inspect private capture if present', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
