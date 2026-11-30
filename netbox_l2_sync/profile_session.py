"""Read-only cold/warm comparison of independent playbooks in one private scope."""
import argparse
import os
import re
import shutil
from time import monotonic

from collect_worker import ROOT
from netbox_sync import NetBoxAPI
from platform_registry import api_platform
from execution_context import execution_scope
from action_probe import probe
from compare_probe import compare_capture


def main():
    from dotenv import load_dotenv
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('device')
    parser.add_argument('--expected-sha', required=True)
    args = parser.parse_args()
    if not re.fullmatch('[0-9a-f]{64}', args.expected_sha):
        parser.error('Invalid SHA-256')
    os.umask(0o077)
    load_dotenv(ROOT/'.env')
    try:
        api = NetBoxAPI(os.environ['NETBOX_URL'], os.environ['NETBOX_TOKEN'])
        dev = api.one('dcim/devices/', {'name': args.device})
        if not dev or dev['name'] != args.device:
            raise ValueError('Device not found')
        platform = api_platform(dev)
        if platform not in ('aruba_aoss', 'aruba_aoscx'):
            raise ValueError('Unsupported device')
        ip = (dev.get('primary_ip4') or {}).get('address', '').split('/')[0]
        model = dev['device_type']['model']
        row = {'id': dev['id'], 'commands': [], 'inventory': {
            'name': dev['name'], 'ip': ip, 'model': model,
            'platform': dev['platform']['slug']}}
        playbook = shutil.which('ansible-playbook')
        if not playbook:
            raise ValueError('Ansible unavailable')
        with execution_scope(cache=True, sessions=True) as context:
            start = monotonic()
            first = probe(api, playbook, row, full_evidence=True)
            cold = monotonic()-start
            start = monotonic()
            second = probe(api, playbook, row, full_evidence=True)
            warm = monotonic()-start
            sha = compare_capture(platform, first, second, name=dev['name'], ip=ip, model=model)
            if sha != args.expected_sha:
                raise ValueError('RAW reference mismatch')
            if context.observations != [False, True]:
                raise ValueError('Socket reuse not proven')
            print(f'Cold full probe: {cold:.2f}s')
            print(f'Warm full probe: {warm:.2f}s')
            print('RAW SHA-256:', sha)
            print('RAW, normalized, startup, VLAN, ports and LLDP agree')
            print('SCOPED_SESSION_OK')
        return 0
    except Exception as exc:
        print('BLOCKED:', type(exc).__name__)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
