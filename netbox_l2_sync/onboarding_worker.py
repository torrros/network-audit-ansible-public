#!/usr/bin/env python3
"""Fixed Add Devices operations, run as a slot of the existing collect worker."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from collect_worker import ROOT, run_process, target_inventory
from netbox_sync import NetBoxAPI, sync_lldp

sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
from onboarding_input import addresses, discovery_rows
from platform_registry import PLATFORMS, api_platform

QUEUE = 'plugins/l2-topology/onboarding-queue/'
BASE = ROOT / 'outputs' / 'onboarding'


def folder_for(job_id):
    if type(job_id) is not int or job_id <= 0:
        raise ValueError('Invalid job ID')
    return BASE / str(job_id)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    path.chmod(0o600)


def report(folder, pattern):
    files = list(folder.glob(pattern))
    if len(files) != 1:
        raise ValueError('Exactly one new report required')
    return json.loads(files[0].read_text(encoding='utf-8'))


def execute(args, *, timeout, folder, env=None, tick=None):
    # Private controller log; never return raw command output through the API.
    with (folder / 'controller.log').open('ab') as log:
        with subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=log,
                              start_new_session=True, env=env) as proc:
            try:
                if tick is None:
                    return proc.wait(timeout=timeout)
                deadline = time.monotonic() + timeout
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    try:
                        return proc.wait(timeout=min(2, remaining))
                    except subprocess.TimeoutExpired:
                        tick()
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise


def discover(job, folder):
    ips = addresses('\n'.join(job['addresses']))
    if ips != job['addresses']:
        raise ValueError('Noncanonical addresses')
    source = folder / 'ips.txt'
    source.write_text('\n'.join(ips) + '\n', encoding='utf-8')
    if execute([sys.executable, str(ROOT / 'discovery/discovery.py'), '--input', str(source),
                '--output-dir', str(folder)], timeout=3600, folder=folder):
        raise ValueError('Discovery command failed')
    paths = list(folder.glob('discovery_[0-9]*.json'))
    if len(paths) != 1:
        raise ValueError('Exactly one discovery report required')
    data = paths[0].read_bytes()
    rows = discovery_rows(json.loads(data)['results'], ips)
    return {'outcome': 'ok', 'rows': rows, 'source_digest': hashlib.sha256(data).hexdigest()}


def preview_import(job, folder):
    p = job['parameters']
    files = list(folder_for(p['discovery_id']).glob('discovery_[0-9]*.json'))
    if len(files) != 1:
        raise ValueError('Discovery report missing')
    raw = files[0].read_bytes()
    if hashlib.sha256(raw).hexdigest() != p['source_digest']:
        raise ValueError('Discovery report changed')
    data = json.loads(raw)
    selected = set(p['ips'])
    rows = [r for r in data['results'] if r['ip'] in selected and r['snmp_status'] == 'responding']
    if len(rows) != len(selected):
        raise ValueError('Selected discovery rows missing')
    write_json(folder / 'selected.json', {**data, 'results': rows})
    overrides_path = ROOT / 'inputs/device_overrides.json'
    overrides = json.loads(overrides_path.read_text(encoding='utf-8-sig')) if overrides_path.is_file() else {}
    write_json(folder / 'overrides.json', {k: v for k, v in overrides.items() if k in selected})
    return import_run(folder, folder, apply=False)


def import_run(folder, source, *, apply, expected=None):
    args = [sys.executable, str(ROOT / 'netbox/import_devices.py'),
            '--input', str(source / 'selected.json'), '--overrides', str(source / 'overrides.json'),
            '--report-dir', str(folder)]
    if apply:
        args += ['--apply', '--confirm', 'IMPORT', '--expected-plan', expected]
    code = execute(args, timeout=900, folder=folder)
    data = report(folder, 'netbox_preflight_*.json')
    result = {'eligible': data['eligible_devices'], 'plan_digest': data['plan_digest'],
              'review': [{'ip': r['ip'], 'name': r['name'], 'issues': r['issues']} for r in data['review_devices']],
              'conflicts': data['conflicts'],
              'actions': [{k: str(a.get(k, ''))[:250] for k in ('action', 'kind', 'key')} for a in data['actions']]}
    if apply:
        journals = list(folder.glob('netbox_apply_*.json'))
        if len(journals) == 1:
            journal = json.loads(journals[0].read_text(encoding='utf-8'))
            result['journal'] = [{k: str(a.get(k, ''))[:250] for k in ('action', 'kind', 'key', 'operation')}
                                 for a in journal['operations']]
        elif code == 0:
            raise ValueError('Missing import journal')
    return {'outcome': 'ok' if code == 0 else ('partial' if code == 3 else 'failed'), 'result': result}


def pinned_platform(target):
    value = target.get('bootstrap_platform', 'aruba_2530')
    if value == 'aruba_2530':
        return 'aruba_aoss'
    if value in ('aruba_aoscx', 'cisco_ios'):
        return value
    raise ValueError('Unsupported target platform')


def current_target(api, target, inventory):
    platform = pinned_platform(target)
    profile = PLATFORMS[platform]
    static = target_inventory({'name': target['name'], 'device_id': target['id']}, inventory,
                              group=profile['group'])
    info = static['all']['children'][profile['group']]['hosts'][target['name']]
    device = api.req(f"dcim/devices/{target['id']}/")
    if (device['name'] != target['name'] or info['ansible_host'] != target['ip']
            or api_platform(device) != platform
            or info.get('ansible_network_os') != profile['network_os']
            or (device.get('primary_ip4') or {}).get('address', '').split('/')[0] != target['ip']):
        raise ValueError('Device identity changed')
    return static


def publish_progress(api, job, stages):
    try:
        api.req(QUEUE + str(job['id']) + '/progress/', 'POST', {
            'claim_token': job['claim_token'],
            'rows': [{'device_id': pk, 'status': stage} for pk, stage in stages.items()]})
    except Exception:
        # A progress update is advisory; completion uses the original API.
        pass


def bootstrap_cx(api, t, folder, *, apply):
    """Run the narrow CX pilot against a freshly pinned NetBox identity."""
    device = api.req(f"dcim/devices/{t['id']}/")
    if (device.get('id') != t['id'] or device.get('name') != t['name']
            or (device.get('primary_ip4') or {}).get('address', '').split('/')[0] != t['ip']):
        return 'IDENTITY_REVIEW'
    dest = folder / ('cx-' + str(t['id']))
    dest.mkdir(mode=0o700)
    code = execute([sys.executable, str(ROOT / 'ansible/playbooks/01_bootstrap_aoscx.py'),
                    t['name'], '--expected-id', str(t['id']), '--expected-ip', t['ip'],
                    '--apply' if apply else '--test'], timeout=300, folder=dest)
    # Only fixed status lines from this invocation are accepted. Never send
    # the private controller log or CLI output to NetBox.
    lines = (dest / 'controller.log').read_text(encoding='utf-8', errors='replace').splitlines()
    prefix = t['name'] + ': '
    if code == 0 and prefix + 'KEY_OK (no change)' in lines:
        return 'ALREADY_CONFIGURED' if apply else 'KEY_OK'
    if apply and code == 0 and prefix + 'BOOTSTRAP_OK' in lines:
        return 'CONFIGURED'
    if not apply and code == 1 and prefix + 'KEY_REQUIRED' in lines:
        return 'KEY_REQUIRED'
    return 'CRITICAL_REVIEW' if apply else 'FAILED'


def bootstrap_cisco(api, t, inventory, folder, *, apply):
    """Read-only C1 pilot. No credentials or raw CLI output in API results."""
    if apply:
        return 'UNSUPPORTED'
    static = current_target(api, t, inventory)
    host = static['all']['children']['cisco_2960']['hosts'][t['name']]
    device = api.req(f"dcim/devices/{t['id']}/")
    if (device.get('id') != t['id'] or device.get('name') != t['name']
            or api_platform(device) != 'cisco_ios'
            or (device.get('primary_ip4') or {}).get('address', '').split('/')[0] != t['ip']
            or device['device_type'].get('model') != host.get('netbox_model')):
        return 'IDENTITY_REVIEW'
    dest = folder / ('cisco-' + str(t['id']))
    dest.mkdir(mode=0o700)
    code = execute([sys.executable, str(ROOT / 'ansible/playbooks/01_bootstrap_cisco.py'),
                    t['ip'], '--test', '--workers', '1', '--expected-model', host['netbox_model']],
                   timeout=300, folder=dest)
    prefix = t['ip'] + ' ' + t['name'] + ' '
    lines = (dest / 'controller.log').read_text(encoding='utf-8', errors='replace').splitlines()
    matches = [line[len(prefix):].split(': ', 1)[0] for line in lines if line.startswith(prefix)]
    if code == 0 and len(matches) == 1 and matches[0] in ('KEY_OK', 'PASSWORD_READY'):
        current_target(api, t, inventory)
        fresh = api.req(f"dcim/devices/{t['id']}/")
        if (fresh.get('id') != t['id'] or api_platform(fresh) != 'cisco_ios'
                or fresh.get('name') != t['name']
                or (fresh.get('primary_ip4') or {}).get('address', '').split('/')[0] != t['ip']
                or fresh['device_type'].get('model') != host['netbox_model']):
            return 'IDENTITY_REVIEW'
        return matches[0]
    return 'FAILED'


def bootstrap(api, job, folder, *, apply):
    targets = job['parameters']['targets']
    inventory = json.loads(run_process([sys.executable, str(ROOT / 'ansible/inventory/inventory.py'), '--list'],
                                       timeout=60, capture=True))
    results, eligible = [], []
    stages = {t['id']: 'queued' for t in targets}
    for t in targets:
        row = {'device_id': t['id'], 'name': t['name'], 'status': 'FAILED'}
        results.append(row)
        platform = t.get('bootstrap_platform', 'aruba_2530')
        if platform == 'cisco_ios':
            stages[t['id']] = 'checking'
            publish_progress(api, job, stages)
            try:
                row['status'] = bootstrap_cisco(api, t, inventory, folder, apply=apply)
            except Exception:
                row['status'] = 'FAILED'
            stages[t['id']] = 'completed' if row['status'] in ('KEY_OK', 'PASSWORD_READY') else 'failed'
            publish_progress(api, job, stages)
            continue
        if platform == 'aruba_aoscx':
            stages[t['id']] = 'checking'
            publish_progress(api, job, stages)
            try:
                row['status'] = bootstrap_cx(api, t, folder, apply=apply)
            except Exception:
                row['status'] = 'CRITICAL_REVIEW' if apply else 'FAILED'
            stages[t['id']] = ('completed' if row['status'] in
                               ('KEY_OK', 'KEY_REQUIRED', 'CONFIGURED', 'ALREADY_CONFIGURED') else 'failed')
            publish_progress(api, job, stages)
            continue
        if platform != 'aruba_2530':
            row['status'] = 'IDENTITY_REVIEW'
            stages[t['id']] = 'failed'
            continue
        try:
            current_target(api, t, inventory)
            eligible.append((t, row))
        except Exception:
            row['status'] = 'IDENTITY_REVIEW'
            stages[t['id']] = 'failed'
    publish_progress(api, job, stages)
    if eligible:
        expected = folder / 'targets.json'
        write_json(expected, {t['name']: {'ip': t['ip'], 'device_id': t['id']}
                              for t, _ in eligible})
        names = [t['name'] for t, _ in eligible]
        progress_dir = folder / 'progress'
        def tick():
            try:
                for index, (t, _) in enumerate(eligible):
                    path = progress_dir / (str(index) + '.json')
                    if path.is_file():
                        item = json.loads(path.read_text(encoding='utf-8'))
                        if (item['device'] == t['name'] and item['ip'] == t['ip']
                                and item['stage'] in ('checking', 'completed')):
                            stages[t['id']] = item['stage']
                publish_progress(api, job, stages)
            except Exception:
                pass
        args = [sys.executable, str(ROOT / 'ansible/playbooks/01_bootstrap_keys.py'), *names,
                '--apply' if apply else '--test', '--workers', '3', '--debug',
                '--report-dir', str(folder), '--expected-targets', str(expected),
                '--progress-dir', str(progress_dir)]
        if apply:
            args.append('--yes')
        try:
            # Retain the original per-device time budget per wave of three.
            execute(args, timeout=60 + 300 * ((len(names) + 2) // 3), folder=folder, tick=tick)
            data = report(folder, 'bootstrap_*.json')['results']
            expected_ips = {t['name']: t['ip'] for t, _ in eligible}
            by_name = {}
            for item in data:
                name = item['device']
                if name in by_name or name not in expected_ips or item['ip'] != expected_ips[name]:
                    raise ValueError('Bootstrap report identity mismatch')
                by_name[name] = item
            if set(by_name) != set(expected_ips):
                raise ValueError('Incomplete bootstrap report')
            for t, row in eligible:
                row['status'] = str(by_name[t['name']]['status'])[:60]
        except Exception:
            # A missing/invalid report cannot prove that a write did not happen.
            for _, row in eligible:
                row['status'] = 'CRITICAL_REVIEW' if apply else 'FAILED'
    good = {'CONFIGURED', 'ALREADY_CONFIGURED'} if apply else {'KEY_OK'}
    count = sum(r['status'] in good or (not apply and t.get('bootstrap_platform') == 'cisco_ios'
                and r['status'] == 'PASSWORD_READY') for t, r in zip(targets, results))
    return {'outcome': 'ok' if count == len(results) else ('partial' if count else 'failed'),
            'result': {'rows': results}}


def capture_lldp_attempt(t, static, dest, playbook, stages, row, filename, platform):
    """One capture/parse attempt; private sockets and isolated output paths."""
    dest.mkdir(mode=0o700)
    inv = dest / 'inventory.json'
    write_json(inv, static)
    raw = dest / 'raw'
    row['status'] = 'collection-error'
    stages[t['id']] = 'collecting'
    with tempfile.TemporaryDirectory(prefix='nbl-', dir='/tmp') as socket_dir:
        env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=socket_dir,
                   ANSIBLE_LOCAL_TEMP=str(Path(socket_dir) / 'local'))
        if platform == 'aruba_aoscx':
            env.update(ANSIBLE_HOST_KEY_CHECKING='True', ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False',
                       ANSIBLE_HOST_KEY_AUTO_ADD='False', ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko')
        code = execute([playbook, '-i', str(inv), str(ROOT / 'ansible/playbooks' / filename),
                        '-e', json.dumps({'lldp_raw_root': str(raw)})],
                       timeout=900 if filename == '03_collect_lldp.yml' else 150, folder=dest, env=env)
    if code:
        raise ValueError('LLDP capture failed')
    snapshots = list(raw.glob('*/*.json'))
    if len(snapshots) != 1:
        raise ValueError('Unexpected snapshot count')
    source = json.loads(snapshots[0].read_text(encoding='utf-8'))
    if (source.get('inventory_name') != t['name'] or source.get('management_ip') != t['ip']
            or source.get('platform') != platform or source.get('scan_complete') is not True):
        raise ValueError('Snapshot identity mismatch')
    row['status'] = 'parse-error'
    stages[t['id']] = 'parsing'
    observations = dest / 'observations'
    if execute([sys.executable, str(ROOT / '04_parse_lldp.py'), str(snapshots[0]),
                '--out-dir', str(observations), '--normalized-dir', str(ROOT / 'outputs/configs/normalized')],
               timeout=120, folder=dest):
        raise ValueError('LLDP parser failed')
    parsed = observations / t['name'] / snapshots[0].name
    doc = json.loads(parsed.read_text(encoding='utf-8'))
    if (doc['identity']['inventory_name'] != t['name']
            or doc['identity'].get('management_ip') != t['ip']
            or doc.get('platform') != platform or doc.get('scan_complete') is not True):
        raise ValueError('Parsed identity or completeness mismatch')
    return (t, doc, snapshots[0], parsed)


def capture_lldp(t, static, folder, playbook, stages):
    row = {'device_id': t['id'], 'name': t['name'], 'status': 'collection-error'}
    try:
        platform = pinned_platform(t)
        profile = PLATFORMS[platform]
        if not profile['collect_lldp']:
            raise ValueError('LLDP not supported for target')
        dest = folder / str(t['id'])
        dest.mkdir(mode=0o700)
        try:
            capture = capture_lldp_attempt(t, static, dest / 'bulk', playbook, stages, row,
                                           profile['lldp_playbook'], platform)
            row['capture_mode'] = 'bulk'
        except Exception:
            # Read-only bounded fallback. Never sync evidence from a failed
            # attempt, and never reuse its raw files or network_cli sockets.
            if platform != 'aruba_aoss':
                raise
            capture = capture_lldp_attempt(t, static, dest / 'per-port', playbook, stages, row,
                                           '03_collect_lldp.yml', platform)
            row['capture_mode'] = 'per-port'
        row['status'] = 'awaiting-sync'
        stages[t['id']] = 'awaiting-sync'
        return row, capture
    except Exception:
        stages[t['id']] = 'failed'
        return row, None


def lldp(api, job, folder, playbook):
    targets = job['parameters']['targets']
    inventory = json.loads(run_process([sys.executable, str(ROOT / 'ansible/inventory/inventory.py'), '--list'],
                                       timeout=60, capture=True))
    results, docs, eligible = {}, [], []
    stages = {t['id']: 'queued' for t in targets}
    for t in targets:
        try:
            eligible.append((t, current_target(api, t, inventory)))
        except Exception:
            results[t['id']] = {'device_id': t['id'], 'name': t['name'], 'status': 'identity-error'}
            stages[t['id']] = 'failed'
    publish_progress(api, job, stages)
    # Parallel reads only; no shared API client in child threads.
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix='onboard-lldp') as pool:
        futures = {pool.submit(capture_lldp, t, static, folder, playbook, stages): t for t, static in eligible}
        pending = set(futures)
        while pending:
            done, pending = wait(pending, timeout=2, return_when=FIRST_COMPLETED)
            for future in done:
                t = futures[future]
                row, capture = future.result()
                results[t['id']] = row
                if capture:
                    try:
                        current_target(api, t, inventory)
                        docs.append((row, *capture))
                    except Exception:
                        row['status'] = 'identity-error'
                        stages[t['id']] = 'failed'
            publish_progress(api, job, stages)
    if docs:
        try:
            # Deterministic single batch sync retains reciprocal evidence and
            # avoids races in link reconciliation. Never mark links stale.
            order = {t['id']: i for i, t in enumerate(targets)}
            docs.sort(key=lambda item: order[item[1]['id']])
            for _, t, _, _, _ in docs:
                current_target(api, t, inventory)
                stages[t['id']] = 'syncing'
            publish_progress(api, job, stages)
            sync_lldp(api, [d[2] for d in docs], create_interfaces=True, mark_stale=False)
            for row, t, doc, raw, parsed in docs:
                row['status'] = 'synced'
                stages[t['id']] = 'completed'
                for src, kind in ((raw, 'raw'), (parsed, 'observations')):
                    directory = ROOT / 'outputs/topology' / kind / t['name']
                    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                    if not (directory / src.name).exists():
                        shutil.copy2(src, directory / src.name)
        except Exception:
            for row, t, *_ in docs:
                if row['status'] != 'synced':
                    row['status'] = 'sync-error-review'
                    stages[t['id']] = 'failed'
    rows = [results[t['id']] for t in targets]
    count = sum(row['status'] == 'synced' for row in rows)
    return {'outcome': 'ok' if count == len(rows) else ('partial' if count else 'failed'),
            'result': {'rows': rows}}


def handle(api, job, playbook, bootstrap_mode='off'):
    if job['operation'] == 'bootstrap-apply' and bootstrap_mode != 'live':
        raise ValueError('SSH Bootstrap Apply is disabled locally')
    folder = folder_for(job['id'])
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    op = job['operation']
    if op == 'discovery':
        return discover(job, folder)
    if op == 'import-preview':
        return preview_import(job, folder)
    if op == 'import-apply':
        p = job['parameters']
        return import_run(folder, folder_for(p['preview_id']), apply=True, expected=p['plan_digest'])
    if op == 'bootstrap-test' or (op == 'bootstrap-apply' and bootstrap_mode == 'live'):
        return bootstrap(api, job, folder, apply=op == 'bootstrap-apply')
    if op == 'lldp':
        return lldp(api, job, folder, playbook)
    raise ValueError('Unsupported operation or mode')


def onboarding_slot(api, playbook, stop, *, interval, bootstrap_mode='off'):
    print(f'Add Devices slot started; SSH Bootstrap mode: {bootstrap_mode}', flush=True)
    while not stop.is_set():
        try:
            job = api.req(QUEUE + 'claim/', 'POST', {
                'mode': 'off',  # Old server must not infer permission from VLAN mode.
                'bootstrap_mode': bootstrap_mode})['job']
        except Exception:
            # Existing older NetBox or temporary API outage must not stop
            # ordinary configuration/VLAN workers.
            stop.wait(max(interval, 10))
            continue
        if not job:
            stop.wait(interval)
            continue
        print(f"Onboarding job {job['id']}: {job['operation']}", flush=True)
        try:
            result = handle(api, job, playbook, bootstrap_mode)
        except Exception as exc:
            print(f"Onboarding job {job['id']}: {type(exc).__name__}; inspect private report", flush=True)
            result = {'outcome': 'controller-error'}
        try:
            api.req(QUEUE + str(job['id']) + '/finish/', 'POST',
                    {**result, 'claim_token': job['claim_token']})
        except Exception:
            print(f"Onboarding job {job['id']}: completion not acknowledged; inspect NetBox", flush=True)
            return 1
        print(f"Onboarding job {job['id']}: {result['outcome']}", flush=True)
    return 0
