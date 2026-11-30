#!/usr/bin/env python3
"""Pull one-device read-only jobs from NetBox; run on the automation controller."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from threading import Event

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netbox_sync import NetBoxAPI, sanitize_config, to_timestamp
from parsers.config_dispatch import parse_snapshot
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
from platform_registry import PLATFORMS, api_platform, RESERVED

QUEUE = 'plugins/l2-topology/collection-queue/'
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}')


def target_inventory(job, inventory, *, group='aruba_2530'):
    name = job['name']
    if not isinstance(name, str) or not NAME.fullmatch(name) or name in RESERVED:
        raise ValueError('Unsafe inventory name')
    if group not in {p['group'] for p in PLATFORMS.values()}:
        raise ValueError('Unsupported inventory group')
    hosts = inventory.get(group, {}).get('hosts', [])
    info = inventory.get('_meta', {}).get('hostvars', {}).get(name)
    if name not in hosts or not info or info.get('netbox_device_id') != job['device_id']:
        raise ValueError('Device is not uniquely eligible in Aruba inventory')
    ip = info.get('ansible_host')
    if ip and any(other != name and inventory['_meta']['hostvars'].get(other, {}).get('ansible_host') == ip
                  for other in inventory['_meta']['hostvars']):
        raise ValueError('Duplicate management IP in Aruba inventory')
    # Exactly one literal host. Never pass user input as a limit expression.
    return {'all': {'children': {group: {'hosts': {name: info}}}}}


def run_process(args, *, timeout, capture=False, env=None):
    with subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True, env=env) as proc:
        try:
            stdout, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise
        if proc.returncode:
            raise RuntimeError('Controller command failed')
        return stdout


def collect(api, job, playbook):
    name = job['name']
    phase = 'inventory-error'
    print(f"Job {job['id']}: validating inventory", flush=True)
    try:
        inventory = json.loads(run_process([sys.executable, str(ROOT / 'ansible/inventory/inventory.py'), '--list'],
                                           timeout=60, capture=True))
        device = api.req(f"dcim/devices/{job['device_id']}/")
        platform = api_platform(device)
        if not platform or not PLATFORMS[platform]['collect_config']:
            raise ValueError('Unsupported platform')
        if job.get('platform', 'aruba_aoss') != platform or device.get('name') != name:
            raise ValueError('Device identity changed')
        profile = PLATFORMS[platform]
        static = target_inventory(job, inventory, group=profile['group'])
        ip = (device.get('primary_ip4') or {}).get('address', '').split('/')[0]
        host = static['all']['children'][profile['group']]['hosts'][name]
        if host.get('ansible_network_os') != profile['network_os']:
            raise ValueError('Inventory platform mismatch')
        if not ip or ip != host.get('ansible_host'):
            raise ValueError('Management IP mismatch')
        phase = 'collection-error'
        if platform == 'cisco_ios':
            # Reuse the C1 bounded, pinned-host credential resolver. Do not
            # place the password in dynamic inventory, logs or process argv.
            import importlib
            sys.path.insert(0, str(ROOT / 'ansible/playbooks'))
            bootstrap = importlib.import_module('01_bootstrap_cisco')
            common = bootstrap.common
            if (bootstrap.TARGETS.get(ip) != name or host.get('ansible_user') != common.SSH_USER
                    or host.get('netbox_model') != 'WS-C2960-24TT-L'):
                raise ValueError('Cisco pilot identity mismatch')
            client, password = common.connect_password_verified(ip)
            try:
                session = bootstrap.lldp.Session(client, name)
                version = bootstrap.parse_version(bootstrap.lldp.identity(session, ip))
                if version['model'] != host['netbox_model']:
                    raise ValueError('Cisco PID mismatch')
                bootstrap.lldp.capture(session, ip)
            finally:
                client.close()
            host.update(ansible_password=password, ansible_ssh_private_key_file=None,
                        ansible_paramiko_look_for_keys=False)
            del password
        print(f"Job {job['id']}: collecting configuration", flush=True)
        outputs = ROOT / 'outputs'
        outputs.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='collect-', dir=outputs) as tmp:
            temp = Path(tmp)
            inv = temp / 'inventory.json'
            inv.write_text(json.dumps(static), encoding='utf-8')
            inv.chmod(0o600)
            scratch = temp / 'raw'
            # Separate persistent SSH sockets and local Ansible temp files per capture.
            # Use a short private path to stay below Unix-domain socket path limits.
            with tempfile.TemporaryDirectory(prefix='nbc-', dir='/tmp') as isolated:
                env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=isolated,
                           ANSIBLE_LOCAL_TEMP=str(Path(isolated) / 'local'))
                if platform == 'aruba_aoscx':
                    env.update(ANSIBLE_HOST_KEY_CHECKING='True', ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False',
                               ANSIBLE_HOST_KEY_AUTO_ADD='False', ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko')
                if platform == 'cisco_ios':
                    env.update(ANSIBLE_HOST_KEY_CHECKING='True', ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False',
                               ANSIBLE_HOST_KEY_AUTO_ADD='False', ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko',
                               ANSIBLE_PARAMIKO_LOOK_FOR_KEYS='False', ANSIBLE_LOG_PATH='/dev/null',
                               ANSIBLE_DEBUG='False', ANSIBLE_DISPLAY_ARGS_TO_STDOUT='False',
                               ANSIBLE_PERSISTENT_LOG_MESSAGES='False')
                run_process([playbook, '-i', str(inv), str(ROOT / 'ansible/playbooks' / profile['config_playbook']),
                             '-e', json.dumps({'snapshot_root': str(scratch)})], timeout=300, env=env)
            files = list((scratch / name).glob('*.json'))
            if len(files) != 1 or len(list(scratch.glob('*/*.json'))) != 1:
                raise ValueError('Exactly one new snapshot required')
            phase = 'parse-error'
            print(f"Job {job['id']}: parsing capture", flush=True)
            source = json.loads(files[0].read_text(encoding='utf-8'))
            if source.get('inventory_name') != name or source.get('management_ip') != ip or source.get('platform') != platform:
                raise ValueError('Capture identity mismatch')
            raw_folder = outputs / 'configs/raw' / name
            raw_folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = raw_folder / files[0].name
            # Keep the original capture and refuse to overwrite an existing name.
            os.link(files[0], path)
            doc = parse_snapshot(path)
            if platform == 'cisco_ios' and doc['identity']['model'] != host.get('netbox_model'):
                raise ValueError('Cisco capture PID mismatch')
            normalized = sanitize_config(doc)
            norm_folder = outputs / 'configs/normalized' / name
            norm_folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            norm_file = norm_folder / path.name
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=norm_folder,
                                             prefix='.collect-', delete=False) as stream:
                pending = Path(stream.name)
                json.dump(doc, stream, ensure_ascii=False, indent=2)
                stream.write('\n')
            try:
                os.link(pending, norm_file)
            finally:
                pending.unlink(missing_ok=True)
            phase = 'sync-error'
            print(f"Job {job['id']}: uploading snapshot", flush=True)
            # Recheck identity before using the exact new capture; never upload an old latest file.
            device = api.req(f"dcim/devices/{job['device_id']}/")
            if (device.get('name') != name or api_platform(device) != platform
                    or (device.get('primary_ip4') or {}).get('address', '').split('/')[0] != ip):
                raise ValueError('Device changed during collection')
            result = api.req('plugins/l2-topology/config-snapshots/', 'POST', {
                'device': job['device_id'], 'source_hash': doc['metadata']['raw_sha256'],
                'collected_at': to_timestamp(source['collected_utc']), 'parser_schema': doc['schema_version'],
                'platform': platform, 'normalized': normalized,
                'raw_config': source['commands']['show running-config']})
            # Bind the completion to this particular capture, even when ingestion
            # refreshes an existing snapshot ID with unchanged RAW.
            normalized_digest = hashlib.sha256(json.dumps(
                normalized, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                allow_nan=False).encode('utf-8')).hexdigest()
            return {'result': 'ok', 'snapshot_id': result['id'],
                    'source_hash': doc['metadata']['raw_sha256'],
                    'collected_at': to_timestamp(source['collected_utc']),
                    'normalized_digest': normalized_digest}
    except Exception:
        # Never print CLI output, exception payloads, token, or configuration.
        return {'result': phase}


def run_slot(api, playbook, stop, *, interval, once=False):
    """One independent slot. A failed device does not stop other slots."""
    while not stop.is_set():
        try:
            job = api.req(QUEUE + 'claim/', 'POST', (
                {'combined_preflight': True} if os.environ.get('NETBOX_L2_COMBINED_PREFLIGHT') == '1'
                and not once else {}))['job']
        except Exception:
            print('Queue unavailable', flush=True)
            if once:
                return 1
            stop.wait(interval)
            continue
        if not job:
            if once:
                print('No queued jobs', flush=True)
                return 0
            stop.wait(interval)
            continue
        result = None
        if job.get('execution_preflight'):
            try:
                from combined_preflight import collect_for_execution
                result = collect_for_execution(api, job, playbook)
            except Exception:
                # Read-only optimization only; a failed simulation must not prevent
                # recording a drifted RAW backup by the established collector.
                print(f"Job {job['id']}: combined preflight fallback", flush=True)
        if result is None:
            result = collect(api, job, playbook)
        try:
            api.req(QUEUE + str(job['id']) + '/finish/', 'POST',
                    {**result, 'claim_token': job['claim_token']})
        except Exception:
            print(f"Job {job['id']}: could not report completion; inspect NetBox", flush=True)
            stop.set()  # Let other already claimed jobs finish; do not claim more.
            return 1
        print(f"Job {job['id']}: {result['result']}", flush=True)
        if once:
            return 0 if result['result'] == 'ok' else 1
    return 0


def main():
    from dotenv import load_dotenv
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--once', action='store_true', help='Claim at most one job and exit')
    p.add_argument('--interval', type=int, default=5)
    p.add_argument('--apply-mode', choices=('off', 'check', 'live'), default='off',
                   help='Execution controller mode; off by default, check performs read-only simulation')
    p.add_argument('--bootstrap-mode', choices=('off', 'live'),
                   default=os.environ.get('NETBOX_L2_BOOTSTRAP_MODE', 'off'),
                   help='Independent SSH Bootstrap Apply policy; off by default')
    p.add_argument('--workers', type=int, default=4, help='Concurrent device collections (1-8; default 4)')
    args = p.parse_args()
    if not 1 <= args.workers <= 8:
        p.error('Workers must be between 1 and 8')
    if args.bootstrap_mode not in ('off', 'live'):
        p.error('Invalid NETBOX_L2_BOOTSTRAP_MODE')
    if args.once and (args.apply_mode != 'off' or args.bootstrap_mode != 'off'):
        p.error('--once is only for collection jobs')
    if args.interval < 2:
        p.error('Interval must be at least 2 seconds')
    os.umask(0o077)
    load_dotenv(ROOT / '.env')
    url, token = os.getenv('NETBOX_URL'), os.getenv('NETBOX_TOKEN')
    if not url or not token:
        p.error('Missing NetBox URL or token')
    playbook = shutil.which('ansible-playbook')
    if not playbook:
        p.error('ansible-playbook is not on PATH')
    def new_api():
        return NetBoxAPI(url, token, apply=True)
    api = new_api()  # Validate transport before starting slots.
    outputs = ROOT / 'outputs'
    outputs.mkdir(mode=0o700, exist_ok=True)
    with (outputs / '.collect-worker.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            p.error('A collection worker already holds the local lock')
        count = 1 if args.once else args.workers
        print(f'Collection worker started: {count} concurrent slot(s)', flush=True)
        stop = Event()
        if args.once:
            return run_slot(api, playbook, stop, interval=args.interval, once=True)
        with ThreadPoolExecutor(max_workers=count + 1 + int(args.apply_mode != 'off'), thread_name_prefix='collect') as pool:
            def run():
                try:
                    return run_slot(new_api(), playbook, stop, interval=args.interval)
                except Exception:
                    print('Collection slot stopped unexpectedly; inspect active jobs', flush=True)
                    stop.set()
                    return 1
            futures = [pool.submit(run) for _ in range(count)]
            from onboarding_worker import onboarding_slot
            futures.append(pool.submit(onboarding_slot, new_api(), playbook, stop,
                                       interval=args.interval, bootstrap_mode=args.bootstrap_mode))
            if args.apply_mode != 'off':
                from execution_worker import execution_slot
                print(f'Execution controller mode: {args.apply_mode}', flush=True)
                futures.append(pool.submit(execution_slot, new_api(), playbook, stop,
                                           interval=args.interval, mode=args.apply_mode))
            return max(f.result() for f in futures)


if __name__ == '__main__':
    raise SystemExit(main())
