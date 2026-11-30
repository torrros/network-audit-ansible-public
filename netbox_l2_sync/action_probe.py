"""Opt-in single-action read-only capture; never applies or saves configurations."""
import json
import os
import sys
import tempfile
from pathlib import Path
from time import monotonic

from collect_worker import ROOT, run_process, target_inventory
from execution_context import load_inventory, validate_fresh_identity, phase_environment, run_scoped
from platform_registry import PLATFORMS, api_platform
from netbox_sync import sanitize_config
from parsers.config_dispatch import parse_snapshot
from planner.execution import cx_row, require
from cx_probe import validate_evidence

AOSS_BASE = {'show running-config', 'show config status', 'show system', 'details'}
AOSS_FULL = {'show vlans', 'show interfaces brief', 'show lldp info remote-device',
             'show lldp info remote-device detail'}


def validate_source(source, row, platform, full):
    info = row['inventory']
    require(source.get('platform') == platform and source.get('inventory_name') == info['name']
            and source.get('management_ip') == info['ip'], 'identity-mismatch')
    if platform == 'aruba_aoscx':
        require(source.get('netbox_model') == info['model'], 'identity-mismatch')
        validate_evidence(source, full)
    else:
        out = source.get('commands')
        require(isinstance(out, dict) and set(out) == AOSS_BASE | (AOSS_FULL if full else set())
                and out['details'] == {} and source.get('check_mode_ok') is False
                and all(isinstance(value, str) and value.strip()
                        for key, value in out.items() if key != 'details')
                and 'Running configuration:' in out['show running-config'], 'unknown-output')
    # Dirty startup is expected in Final Verify. The worker still enforces
    # clean startup at preflight, save and final sync as appropriate.


def probe(api, playbook, row, *, full_evidence=True):
    require(type(full_evidence) is bool, 'unknown-output')
    started = monotonic()
    platform = 'aruba_aoscx' if cx_row(row) else 'aruba_aoss'
    profile = PLATFORMS[platform]
    info = row['inventory']
    dev = api.req(f"dcim/devices/{row['id']}/")
    inv = load_inventory(lambda: json.loads(run_process(
        [sys.executable, str(ROOT/'ansible/inventory/inventory.py'), '--list'],
        timeout=60, capture=True)))
    static = target_inventory({'name': info['name'], 'device_id': row['id']},
                              inv, group=profile['group'])
    host = static['all']['children'][profile['group']]['hosts'][info['name']]
    require(api_platform(dev) == platform and dev.get('name') == info['name']
            and (dev.get('primary_ip4') or {}).get('address', '').split('/')[0] == info['ip']
            and (dev.get('device_type') or {}).get('model') == info['model']
            and host.get('ansible_host') == info['ip'] and host.get('netbox_model') == info['model']
            and host.get('ansible_network_os') == profile['network_os'], 'identity-mismatch')
    validate_fresh_identity(dev, row, platform)
    label = 'full' if full_evidence else 'reduced'
    print(f"Execution probe: {info['name']} action/{label} started", flush=True)
    with tempfile.TemporaryDirectory(prefix='nbap-', dir='/tmp') as tmp:
        path = Path(tmp)
        inventory, extra, output = path/'inventory.json', path/'vars.json', path/'profile.json'
        inventory.write_text(json.dumps(static), encoding='utf-8')
        extra.write_text(json.dumps({'profile_platform': platform, 'profile_capture': True,
                                     'profile_full': full_evidence, 'profile_allow_dirty': True}),
                         encoding='utf-8')
        env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=tmp,
                   ANSIBLE_LOCAL_TEMP=str(path/'local'), ANSIBLE_HOST_KEY_CHECKING='True',
                   ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False', ANSIBLE_HOST_KEY_AUTO_ADD='False',
                   ANSIBLE_PERSISTENT_LOG_MESSAGES='False', ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko',
                   ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT='0.1',
                   ANSIBLE_ACTION_PLUGINS=str(ROOT/'ansible/action_plugins'),
                   NETBOX_L2_CLI_PROFILE_DIR=tmp)
        env = phase_environment(env, ROOT, row, static, eligible=True)
        run_scoped(run_process, [playbook, '-i', str(inventory), str(ROOT/'ansible/playbooks/05_profile_cli.yml'),
                     '-e', '@'+str(extra)], timeout=300, env=env)
        source = json.loads(output.read_text(encoding='utf-8'))
        validate_source(source, row, platform, full_evidence)
        doc = sanitize_config(parse_snapshot(output))
    print(f"Execution probe: {info['name']} action/{label} playbook-ok ({monotonic()-started:.1f}s)",
          flush=True)
    return source, doc
