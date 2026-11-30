"""Read-only latency benchmark using the installed network_cli transport."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from time import monotonic

from collect_worker import ROOT, run_process, target_inventory
from netbox_sync import NetBoxAPI
from platform_registry import PLATFORMS, api_platform


def main():
    from dotenv import load_dotenv
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('device')
    parser.add_argument('--expected-sha', help='Optional known current RAW SHA-256')
    parser.add_argument('--compare-probe', action='store_true',
                        help='Compare full existing probe with fixed read-only action capture')
    parser.add_argument('--reduced', action='store_true', help='Compare reduced read-only evidence')
    args = parser.parse_args()
    if args.reduced and not args.compare_probe:
        parser.error('--reduced requires --compare-probe')
    if args.expected_sha is not None and not re.fullmatch('[0-9a-f]{64}', args.expected_sha):
        parser.error('Invalid expected SHA-256')
    os.umask(0o077)
    load_dotenv(ROOT/'.env')
    try:
        api = NetBoxAPI(os.environ['NETBOX_URL'], os.environ['NETBOX_TOKEN'])
        dev = api.one('dcim/devices/', {'name': args.device})
        if not dev or dev['name'] != args.device:
            raise ValueError('Missing unique device')
        platform = api_platform(dev)
        profile = PLATFORMS[platform]
        inventory_started = monotonic()
        inventory = json.loads(run_process([sys.executable, str(ROOT/'ansible/inventory/inventory.py'),
                                            '--list'], timeout=60, capture=True))
        static = target_inventory({'name': dev['name'], 'device_id': dev['id']},
                                  inventory, group=profile['group'])
        host = static['all']['children'][profile['group']]['hosts'][dev['name']]
        ip = (dev.get('primary_ip4') or {}).get('address', '').split('/')[0]
        if (not ip or ip != host['ansible_host']
                or host['ansible_network_os'] != profile['network_os']
                or host['netbox_model'] != dev['device_type']['model']):
            raise ValueError('Identity mismatch')
        inventory_elapsed = monotonic()-inventory_started
        executable = shutil.which('ansible-playbook')
        if not executable:
            raise ValueError('Ansible unavailable')
        if args.compare_probe:
            # Keep the established default for both comparison arms.
            os.environ['ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT'] = '0.1'
            os.environ.pop('NETBOX_L2_ACTION_PROBE', None)
            from execution_worker import invoke
            row = {'id': dev['id'], 'commands': [],
                   'inventory': {'name': dev['name'], 'ip': ip,
                                 'model': dev['device_type']['model'],
                                 'platform': (dev.get('platform') or {}).get('slug')}}
            started = monotonic()
            baseline = invoke(api, executable, row, 'probe', full_evidence=not args.reduced)
            baseline_elapsed = monotonic()-started
        with tempfile.TemporaryDirectory(prefix='nbcli-', dir='/tmp') as tmp:
            path = Path(tmp)
            inv, extra, output = path/'inventory.json', path/'vars.json', path/'profile.json'
            inv.write_text(json.dumps(static), encoding='utf-8')
            extra.write_text(json.dumps({'profile_platform': platform,
                                         'profile_capture': args.compare_probe,
                                         'profile_full': not args.reduced}),
                             encoding='utf-8')
            env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=tmp,
                       ANSIBLE_LOCAL_TEMP=str(path/'local'),
                       ANSIBLE_HOST_KEY_CHECKING='True', ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False',
                       ANSIBLE_HOST_KEY_AUTO_ADD='False', ANSIBLE_PERSISTENT_LOG_MESSAGES='False',
                       ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko',
                       ANSIBLE_ACTION_PLUGINS=str(ROOT/'ansible/action_plugins'),
                       NETBOX_L2_CLI_PROFILE_DIR=tmp)
            start = monotonic()
            try:
                run_process([executable, '-i', str(inv),
                             str(ROOT/'ansible/playbooks/05_profile_cli.yml'), '-e', '@'+str(extra)],
                            timeout=300, env=env)
            except RuntimeError:
                allowed = {'invalid-platform', 'socket-unavailable', 'rpc-failed',
                           'invalid-response', 'empty-response', 'raw-header',
                           'startup-dirty', 'raw-changed', 'ansible-task'}
                code = 'playbook-failed'
                if output.is_file():
                    failure = json.loads(output.read_text(encoding='utf-8')).get('error')
                    if isinstance(failure, str) and failure in allowed:
                        code = failure
                print('BLOCKED: '+code)
                return 1
            elapsed = monotonic()-start
            result = json.loads(output.read_text(encoding='utf-8'))
            if args.compare_probe:
                from parsers.config_dispatch import parse_snapshot
                from netbox_sync import sanitize_config
                from compare_probe import compare_capture
                parse_started = monotonic()
                doc = sanitize_config(parse_snapshot(output))
                candidate_elapsed = inventory_elapsed + elapsed + monotonic()-parse_started
                sha = compare_capture(platform, baseline, (result, doc),
                                      name=dev['name'], ip=ip, model=dev['device_type']['model'],
                                      full=not args.reduced)
                if args.expected_sha is not None and sha != args.expected_sha:
                    raise ValueError('RAW does not match reference')
                label = 'reduced' if args.reduced else 'full'
                print(f'Existing {label} probe (including inventory): {baseline_elapsed:.2f}s')
                print(f'Action {label} probe (playbook only): {elapsed:.2f}s')
                print(f'Action inventory + playbook + parse (API lookup excluded): {candidate_elapsed:.2f}s')
                print('RAW SHA-256:', sha)
                print('RAW, normalized, startup and available operational evidence agree'
                      if args.reduced else 'RAW, normalized, startup, VLAN, ports and LLDP agree')
                print('ACTION_PROBE_COMPARE_OK')
                return 0
        if args.expected_sha is not None and result['raw_sha256'] != args.expected_sha:
            raise ValueError('RAW does not match reference')
        print(f"{args.device} {platform}: playbook {elapsed:.2f}s")
        print('Startup clean:', result['startup_clean'])
        print('RAW SHA-256:', result['raw_sha256'])
        for index, rows in enumerate(result['rounds'], 1):
            print(f"Round {index}: {sum(row['seconds'] for row in rows):.3f}s")
            for row in rows:
                print(f"  {row['seconds']:7.3f}s  {row['bytes']:7d} bytes  {row['command']}")
        print('CLI_PROFILE_OK')
        return 0
    except Exception as exc:
        print('BLOCKED:', type(exc).__name__)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
