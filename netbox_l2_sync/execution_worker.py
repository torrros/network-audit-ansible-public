"""Sequential execution slot using the existing controller process and inventory."""
import json
import os
import sys
import tempfile
import subprocess
from time import monotonic, monotonic_ns
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from execution_context import execution_scope, disable_reuse
from pathlib import Path
from collect_worker import ROOT, target_inventory, run_process
from execution_context import load_inventory, validate_fresh_identity, phase_environment, run_scoped
from netbox_sync import sanitize_config, to_timestamp
from parsers.aruba_aoss import parse_snapshot
from parsers.aruba_lldp import parse_summary, parse_details, parse_bulk_details
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
from planner.execution import (Blocked, require, validate_payload, live_device,
                               verify_membership, verify_outside_vlan, startup_clean,
                               rollback_plan, verify_restored, cx_row, execution_mode_allowed,
                               SAVE_BATCH_SIZE)
from planner import cx_execution
from parsers.aoscx_lldp import capture_rows as cx_lldp_rows
from planner.precheck import raw_hash
from save_evidence import (validate_minimal_save, use_minimal_save,
                           reuse_candidate, reusable_save)

QUEUE = 'plugins/l2-topology/execution-queue/'


def inventory_for(api, row, timings=None):
    inventory_start = monotonic()
    info = row['inventory']
    inv = load_inventory(lambda: json.loads(run_process(
        [sys.executable, str(ROOT/'ansible/inventory/inventory.py'), '--list'],
        timeout=60, capture=True)))
    static = target_inventory({'name': info['name'], 'device_id': row['id']}, inv)
    host = static['all']['children']['aruba_2530']['hosts'][info['name']]
    inventory_elapsed = monotonic() - inventory_start
    identity_start = monotonic()
    device = api.req(f"dcim/devices/{row['id']}/")
    require(device.get('name') == info['name'] and host['ansible_host'] == info['ip']
            and (device.get('primary_ip4') or {}).get('address', '').split('/')[0] == info['ip']
            and host['netbox_model'] == info['model'], 'identity-mismatch')
    validate_fresh_identity(device, row, 'aruba_aoss')
    if timings is not None:
        timings.update(inventory=inventory_elapsed, identity=monotonic()-identity_start)
    return static


def invoke(api, playbook, row, phase, *, expected='', ports=(), live=False, full_evidence=True, bulk_lldp=True,
           minimal_save=False, stamp_save=False):
    require(not minimal_save or (phase == 'save_probe' and live and not full_evidence), 'unknown-output')
    require(not stamp_save or (phase == 'save_probe' and live and not full_evidence
                              and not minimal_save), 'unknown-output')
    if (os.environ.get('NETBOX_L2_ACTION_PROBE') == '1' and phase == 'probe'
            and not live and not minimal_save and (cx_row(row) or bulk_lldp or not full_evidence)):
        from action_probe import probe
        return probe(api, playbook, row, full_evidence=full_evidence)
    if cx_row(row):
        require(phase in ('probe', 'probe_check', 'apply_probe', 'save_probe')
                and (phase in ('probe', 'probe_check') and not live
                     or phase in ('apply_probe', 'save_probe') and live
                     and os.environ.get('NETBOX_L2_CX_APPLY_LIVE') == '1'), 'unknown-output')
        from cx_probe import probe
        started_at = monotonic()
        print(f"Execution probe: {row['inventory']['name']} {phase} started", flush=True)
        result = probe(api, playbook, row, phase=phase, expected=expected, live=live,
                       full_evidence=full_evidence, minimal_save=minimal_save,
                       **({'stamp_save': True} if stamp_save else {}))
        print(f"Execution probe: {row['inventory']['name']} {phase} playbook-ok ({monotonic()-started_at:.1f}s)", flush=True)
        return result
    fast_reads = (os.environ.get('NETBOX_L2_FAST_PHASE_READS') == '1'
                  and phase in ('probe_check', 'apply_probe', 'save_probe')
                  and (bulk_lldp or not full_evidence))
    profile_timing = os.environ.get('NETBOX_L2_EXECUTION_PROFILE') == '1'
    timings = {}
    static = inventory_for(api, row, timings=timings) if profile_timing else inventory_for(api, row)
    with tempfile.TemporaryDirectory(prefix='nbe-', dir='/tmp') as temp:
        path = Path(temp)
        inv, extra, probe = path/'inventory.json', path/'vars.json', path/'probe.json'
        inv.write_text(json.dumps(static), encoding='utf-8')
        extra.write_text(json.dumps({'phase': phase, 'expected_hash': expected,
                                     'approved_commands': row['commands'], 'probe_file': str(probe),
                                     'route_ports': sorted(ports, key=int), 'live_authorized': live,
                                     'full_evidence': full_evidence, 'bulk_lldp': bulk_lldp,
                                     'profile_save': bool((profile_timing or stamp_save) and phase == 'save_probe'),
                                     'minimal_save': minimal_save}), encoding='utf-8')
        env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=temp,
                   ANSIBLE_LOCAL_TEMP=str(path/'local'), ANSIBLE_HOST_KEY_CHECKING='True',
                   ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False', ANSIBLE_HOST_KEY_AUTO_ADD='False',
                   ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko')
        name = row['inventory']['name']
        if fast_reads:
            from fast_phase import action_environment
            env = action_environment(env, ROOT, temp)
            print(f'AOS-S fast phase reads: {name} {phase}', flush=True)
        filename = '04_execute_vlan_fast.yml' if fast_reads else '04_execute_vlan.yml'
        timing_file = path/'timing.json'
        stamp_file = path/'save-stamp.json'
        if profile_timing or stamp_save:
            from cx_timing import enable_callback
            env = enable_callback(env, ROOT, timing_file)
        env.pop('NETBOX_L2_SAVE_CAPTURE_STAMP_FILE', None)
        if stamp_save:
            env['NETBOX_L2_SAVE_CAPTURE_STAMP_FILE'] = str(stamp_file)
        env = phase_environment(env, ROOT, row, static, eligible=fast_reads)
        started_at = monotonic()
        print(f"Execution probe: {name} {phase} started", flush=True)
        try:
            run_scoped(run_process, [playbook, '-i', str(inv), str(ROOT/'ansible/playbooks'/filename),
                         '-e', '@'+str(extra)], timeout=300, env=env)
        except subprocess.TimeoutExpired:
            print(f"Execution probe: {name} {phase} playbook-timeout ({monotonic()-started_at:.1f}s)", flush=True)
            raise
        except Exception:
            print(f"Execution probe: {name} {phase} playbook-failed ({monotonic()-started_at:.1f}s)", flush=True)
            raise
        print(f"Execution probe: {name} {phase} playbook-ok ({monotonic()-started_at:.1f}s)", flush=True)
        if phase not in ('probe', 'probe_check', 'apply_probe', 'save_probe'):
            return None
        ansible_elapsed = monotonic() - started_at
        parse_start = monotonic()
        source = json.loads(probe.read_text(encoding='utf-8'))
        require(source['inventory_name'] == row['inventory']['name']
                and source['management_ip'] == row['inventory']['ip'], 'identity-mismatch')
        if minimal_save:
            _, doc = validate_minimal_save(source, 'aruba_aoss', expected)
        else:
            doc = sanitize_config(parse_snapshot(probe))
        if stamp_save:
            from cx_timing import capture_started_ns
            source['_post_save_started_ns'] = capture_started_ns(stamp_file)
        if profile_timing:
            from cx_timing import report
            report(phase, 'minimal-save' if minimal_save else ('full' if full_evidence else 'reduced'), timings['inventory'],
                   timings['identity'], ansible_elapsed, monotonic()-parse_start, timing_file,
                   platform='AOS-S', device=name)
        return source, doc


BULK_LLDP = 'show lldp info remote-device detail'
SUMMARY_LLDP = 'show lldp info remote-device'


def preflight_capture(api, playbook, row, ports, *, prefer_bulk=True):
    """Choose an evidence mode before any live write, with one read-only fallback."""
    def read(bulk):
        return invoke(api, playbook, row, 'probe_check' if row['commands'] else 'probe',
                      expected=row['source_hash'], ports=ports, bulk_lldp=bulk)
    if cx_row(row):
        capture = read(True)
        cx_lldp_rows(capture[0])
        return capture
    if prefer_bulk:
        try:
            capture = read(True)
            output = capture[0]['commands']
            parse_bulk_details(output[SUMMARY_LLDP], output[BULK_LLDP])
            return capture
        except Exception:
            # Both probe and probe_check are read-only. Never retry a write.
            print(f"Execution probe: {row['inventory']['name']} LLDP bulk fallback", flush=True)
    return read(False)


def parallel_read(rows, capture):
    """Collect independent read-only probes before advancing the phase."""
    if not rows:
        return {}
    with ThreadPoolExecutor(max_workers=min(4, len(rows))) as pool:
        pending = {
            row['id']: pool.submit(copy_context().run, capture, row)
            for row in rows
        }
    return pending


def validate_neighbors(plan, captures, report):
    """Require reciprocal exact endpoint identity for verified links."""
    bulk_by_device = {}
    cx_devices = {row['id'] for row in plan['devices'] if cx_row(row)}
    summaries = {}
    for row in plan['devices']:
        output = captures[row['id']][0]['commands']
        if row['id'] in cx_devices:
            try:
                entries, detail = cx_lldp_rows(captures[row['id']][0])
            except ValueError as exc:
                raise Blocked('unknown-output') from exc
            summaries[row['id']] = entries
            bulk_by_device[row['id']] = detail
            if row['id'] == plan['target']:
                require(not any(e['local_port'] in plan['target_ports'] for e in entries), 'lldp-mismatch')
            continue
        summary = output['show lldp info remote-device']
        require(all(k in summary for k in ('LocalPort', 'ChassisId', 'PortId', 'SysName')), 'unknown-output')
        entries = parse_summary(summary)
        if BULK_LLDP in output:
            try:
                entries, bulk_by_device[row['id']] = parse_bulk_details(summary, output[BULK_LLDP])
            except ValueError as exc:
                raise Blocked('unknown-output') from exc
        summaries[row['id']] = entries
        # Detect numeric rows the existing fixed-width parser did not consume.
        import re
        require(len(entries) == len(re.findall(r'(?m)^\s*\d+\s*\|', summary)), 'unknown-output')
        if row['id'] == plan['target']:
            # A newly observed neighbor is never silently treated as a free port.
            require(not any(e['local_port'] in plan['target_ports'] for e in entries), 'lldp-mismatch')
    for hop in plan['path']:
        for side, other in (('from', 'to'), ('to', 'from')):
            a, b = hop[side], hop[other]
            port, peer_port = hop[side+'_port'], hop[other+'_port']
            source, doc = captures[a]
            peer_source, peer_doc = captures[b]
            output = source['commands']
            summary = [e for e in summaries[a] if e['local_port'] == port]
            if a in bulk_by_device:
                detail = [entry for entry in bulk_by_device[a] if entry['local_port'] == port]
            else:
                detail = parse_details(output['details'][port])
            if (a not in bulk_by_device and b not in cx_devices and not summary and not detail and hop['status'] == 'manual'
                    and 'Remote Device Information' in output['details'][port]
                    and 'Invalid input' not in output['details'][port]):
                report('manual-no-lldp', a)
                continue
            require(len(summary) == 1 and len(detail) == 1 and detail[0]['local_port'] == port, 'lldp-mismatch')
            entry = detail[0]
            name = (entry['sys_name'] or '').casefold()
            names = {peer_doc['identity']['hostname'].casefold(), peer_source['inventory_name'].casefold()}
            addresses = entry['management_ips']
            require((name in names or (not name and peer_source['management_ip'] in addresses))
                    and (not addresses or peer_source['management_ip'] in addresses)
                    and (entry['remote_port_id'] == peer_port or
                         (not str(entry['remote_port_id']).isdigit() and entry['port_description'] == peer_port)),
                    'lldp-mismatch')


def capture_startup_clean(row, capture):
    output = capture[0]['commands']
    if cx_row(row):
        return cx_execution.startup_clean(output['checkpoint diff startup-config running-config'])
    return startup_clean(output['show config status'])


def upload(api, row, capture):
    source, doc = capture
    require(isinstance(doc, dict) and source.get('evidence_profile') != 'minimal-save', 'sync-failed')
    raw = source['commands']['show running-config']
    return api.req('plugins/l2-topology/config-snapshots/', 'POST',
            {'device': row['id'], 'source_hash': raw_hash(raw), 'collected_at': to_timestamp(source['collected_utc']),
             'parser_schema': doc['schema_version'], 'platform': 'aruba_aoscx' if cx_row(row) else 'aruba_aoss',
             'normalized': doc, 'raw_config': raw})


def execute(api, playbook, job):
    with execution_scope():
        return _execute(api, playbook, job)


def _execute(api, playbook, job):
    token = job['claim_token']
    path = QUEUE + str(job['id']) + '/'
    def report(code, device=None, stage=None):
        data = {'claim_token': token, 'code': code, 'device': device}
        if stage:
            data['stage'] = stage
        api.req(path+'progress/', 'POST', data)
    phase, current, started = 'preflight-failed', None, False
    plan, routes = None, {}
    try:
        rollback = job.get('rollback')
        cx_authorized = (job.get('cx_live_authorized') is True
                         and os.environ.get('NETBOX_L2_CX_APPLY_LIVE') == '1')
        require(execution_mode_allowed(job['payload']['plan'], job['mode'],
                                       rollback=rollback is not None, allow_cx_live=cx_authorized),
                'unknown-output')
        if rollback is None:
            plan = validate_payload(job['payload'], job['digest'], allow_cx_check=True)
        else:
            plan = rollback_plan(job['payload'], job['digest'], rollback['post_hashes'], allow_cx=cx_authorized)
            require(set(rollback['restore']) == {str(r['id']) for r in plan['devices']}, 'config-changed')
        rows = plan['devices']
        routes = {r['id']: set() for r in rows}
        for h in plan['path']:
            routes[h['from']].add(h['from_port'])
            routes[h['to']].add(h['to_port'])
        initial = {}
        # Preserve the established per-port no-LLDP proof for manual hops.
        manual_devices = {h[side] for h in plan['path'] if h['status'] == 'manual'
                          for side in ('from', 'to')}
        def initial_capture(row):
            from combined_preflight import take_capture
            capture = take_capture(job, row)
            if capture is not None:
                print(f"Execution probe: {row['inventory']['name']} reused pinned preflight", flush=True)
                return capture
            return preflight_capture(api, playbook, row, routes[row['id']],
                                     prefer_bulk=row['id'] not in manual_devices)

        pending = parallel_read(rows, initial_capture)
        for row in rows:
            current = row['id']
            source, doc = pending[current].result()
            initial[current] = (source, doc)
            require(doc == job['baseline'][str(current)], 'config-changed')
            access = plan['target_ports'] if current == plan['target'] else []
            tagged = plan.get('target_tagged_ports', []) if current == plan['target'] else []
            if cx_row(row):
                require(source.get('platform') == 'aruba_aoscx', 'identity-mismatch')
                active = cx_execution.live_device(row, doc, source['commands']['show running-config'], source['commands'],
                                                  required_ports=routes[current], access_ports=access,
                                                  vid=plan['vlan'], tagged_ports=tagged, rollback=rollback is not None)
                if rollback is None:
                    cx_execution.expected_document(doc, row, plan['vlan'])
                else:
                    original = rollback['restore'][str(current)]['normalized']
                    expected = cx_execution.expected_document(original, row, plan['vlan'])
                    require(cx_execution.comparable(expected) == cx_execution.comparable(doc), 'config-changed')
            else:
                active = live_device(row, doc, source['commands']['show running-config'], source['commands'],
                                     required_ports=routes[current], access_ports=access, vid=plan['vlan'],
                                     tagged_ports=tagged, rollback=rollback is not None)
            for port in active:
                report('access-up', current)
            if row['commands']:
                require(source.get('check_mode_ok') is True, 'preflight-failed')
            report('preflight-ok', current)
        validate_neighbors(plan, initial, report)
        bulk_mode = {pk: BULK_LLDP in capture[0]['commands'] for pk, capture in initial.items()}
        report('neighbors-ok', stage='preflight')
        # Simulation ran in the same read-only SSH session as the preflight probe.
        # Only acknowledge it after all Python and topology checks have passed.
        for row in rows:
            current = row['id']
            if row['commands']:
                report('check-mode-ok', current)
        if job['mode'] == 'check':
            api.req(path+'complete/', 'POST', {'claim_token': token, 'outcome': 'checked'})
            return
        require(job['mode'] == 'live' and (not any(cx_row(row) for row in rows) or cx_authorized), 'controller-failed')
        verified = {}
        for row in rows:
            current, phase = row['id'], 'apply-failed'
            if row['commands']:
                # Recheck server topology and record possible write before invoking SSH.
                report('apply-start', current, 'applying')
                started = True
                capture = invoke(api, playbook, row, 'apply_probe',
                                 expected=row['source_hash'], ports=routes[current], live=True,
                                 full_evidence=current == rows[-1]['id'],
                                 bulk_lldp=bulk_mode[current])
                report('apply-ok', current)
            else:
                capture = invoke(api, playbook, row, 'probe', ports=routes[current],
                                 bulk_lldp=bulk_mode[current])
            phase = 'verify-failed'
            source, doc = capture
            original, original_doc = initial[current]
            if cx_row(row):
                if rollback is None:
                    cx_execution.verify_membership(original_doc, doc, row, plan['vlan'])
                    cx_execution.verify_raw_delta(original['commands']['show running-config'],
                                                  source['commands']['show running-config'], row, plan['vlan'])
                else:
                    cx_execution.verify_restored(source['commands']['show running-config'], doc,
                                                 rollback['restore'][str(current)])
            else:
                verify_outside_vlan(original['commands']['show running-config'],
                                    source['commands']['show running-config'], original_doc, doc)
                if rollback is None:
                    verify_membership(original_doc, doc, row, plan['vlan'])
                else:
                    verify_restored(source['commands']['show running-config'], doc,
                                    rollback['restore'][str(current)])
            if not row['commands']:
                require(raw_hash(source['commands']['show running-config']) == row['source_hash'], 'unexpected-change')
            verified[current] = (source, doc)
            report('verify-ok', current, 'applying')
        # Re-read earlier devices after the last route operation. The last
        # device was already probed after all applies, so reuse that capture.
        # Every save still checks the exact verified RAW hash in its SSH session.
        phase = 'verify-failed'
        last_id = rows[-1]['id']
        pending = parallel_read(
            [row for row in rows if row['id'] != last_id],
            lambda row: invoke(
                api, playbook, row, 'probe',
                ports=routes[row['id']], bulk_lldp=bulk_mode[row['id']]
            )
        )
        for row in rows:
            current = row['id']
            capture = (verified[current] if current == last_id else
                       pending[current].result())
            require(raw_hash(capture[0]['commands']['show running-config']) ==
                    raw_hash(verified[current][0]['commands']['show running-config']), 'unexpected-change')
            selected = [*plan['target_ports'], *plan.get('target_tagged_ports', [])] if current == plan['target'] else []
            if cx_row(row):
                cx_execution.operational(capture[1], capture[0]['commands'],
                                         required_ports=routes[current], selected_ports=selected)
                used, _ = cx_execution.capacity(capture[0]['commands']['show capacities-status vlan-count'])
                require(used == len(capture[1]['vlans']), 'vlan-table-mismatch')
            else:
                from planner.execution import port_table, vlan_table
                port_states = port_table(capture[0]['commands']['show interfaces brief'])
                require(all(port_states.get(p) == (True, True) for p in routes[current]), 'port-state')
                cap, live_vlans = vlan_table(capture[0]['commands']['show vlans'])
                require(set(live_vlans) == {int(v) for v in capture[1]['vlans']}, 'verify-failed')
                require(all(port_states.get(p, (False, False))[0] for p in selected),
                        'port-state')
            verified[current] = capture
            report('verify-ok', current, 'verifying')
        validate_neighbors(plan, verified, report)
        report('neighbors-ok', stage='verifying')
        saved_captures = {}
        write_rows = [row for row in rows if row['commands']]
        # Old servers omit the capability. A controller never enables it itself.
        parallel_save = job.get('parallel_save') is True
        batch_size = SAVE_BATCH_SIZE if parallel_save else 1
        write_ids = [row['id'] for row in write_rows]
        candidate = (reuse_candidate(write_rows, batch_size)
                     if parallel_save and os.environ.get('NETBOX_L2_REUSE_SAVE_SYNC') == '1'
                     else None)
        save_intervals = {}

        def save_capture(row):
            pk = row['id']
            expected = raw_hash(verified[pk][0]['commands']['show running-config'])
            stamp = pk == candidate
            minimal = use_minimal_save(pk, write_ids, parallel_save) and not stamp
            begin = monotonic_ns()
            capture = invoke(api, playbook, row, 'save_probe', expected=expected,
                             ports=routes[pk], live=True, full_evidence=False, minimal_save=minimal,
                             **({'stamp_save': True} if stamp else {}))
            require((capture[1] is None and capture[0].get('evidence_profile') == 'minimal-save')
                    if minimal else isinstance(capture[1], dict), 'unknown-output')
            require(capture_startup_clean(row, capture)
                    and raw_hash(capture[0]['commands']['show running-config']) == expected,
                    'unexpected-change')
            save_intervals[pk] = (begin, monotonic_ns())
            return capture

        phase = 'save-failed'
        for offset in range(0, len(write_rows), batch_size):
            batch = write_rows[offset:offset+batch_size]
            # Authorize the entire batch before starting any save in it.
            for row in batch:
                current = row['id']
                report('save-start', current, 'saving')
            if parallel_save and len(batch) > 1:
                # This executor joins all submitted operations before proceeding.
                # Keep progress API writes on the orchestration thread.
                pending = parallel_read(batch, save_capture)
                failures = []
                for row in batch:
                    current = row['id']
                    try:
                        saved_captures[current] = pending[current].result()
                    except Exception as exc:
                        failures.append((current, exc))
                        continue
                    report('save-ok', current)
                if failures:
                    current, failure = failures[0]
                    raise failure
            else:
                row = batch[0]
                current = row['id']
                saved_captures[current] = save_capture(row)
                report('save-ok', current)
        # Reuse only a snapshot-quality capture proven to start after all other
        # writes and their post-save guards completed. No proof means fresh Sync.
        last_saved = None if parallel_save and len(write_rows) > 1 else next(reversed(saved_captures))
        if candidate is not None:
            last_saved = reusable_save(candidate, write_ids, saved_captures, save_intervals)
            if last_saved is not None:
                print(f"Execution {job['id']}: reused post-barrier save capture for Sync", flush=True)
            else:
                print(f"Execution {job['id']}: Save capture not ordered; fresh Sync", flush=True)
        snapshots = {}
        phase = 'sync-failed'
        pending = parallel_read(
            [row for row in rows if row['id'] != last_saved],
            lambda row: invoke(
                api, playbook, row, 'probe',
                ports=routes[row['id']],
                full_evidence=False
            )
        )
        for row in rows:
            current, phase = row['id'], 'sync-failed'
            capture = (saved_captures[current] if current == last_saved else
                       pending[current].result())
            require(capture_startup_clean(row, capture)
                    and raw_hash(capture[0]['commands']['show running-config']) ==
                    raw_hash(verified[current][0]['commands']['show running-config']), 'unexpected-change')
            ack = upload(api, row, capture)
            sha = raw_hash(capture[0]['commands']['show running-config'])
            require(isinstance(ack, dict) and type(ack.get('id')) is int
                    and ack.get('device') == current and ack.get('source_hash') == sha,
                    'sync-failed')
            snapshots[str(current)] = {'snapshot_id': ack['id'], 'sha256': sha}
            report('sync-ok', current, 'syncing')
        api.req(path+'complete/', 'POST', {'claim_token': token, 'outcome': 'succeeded',
                                          'snapshots': snapshots})
    except Exception as exc:
        # Never log raw output or exception details. A lost write acknowledgement is uncertain.
        print(f"Execution {job['id']}: {phase}", flush=True)
        try:
            if isinstance(exc, Blocked):
                report(str(exc), current)
            report(phase, current)
        except Exception:
            pass
        if started and plan:
            # Recovery evidence uses fresh inventory and isolated SSH after uncertainty.
            disable_reuse()
            for row in plan['devices']:
                try:
                    upload(api, row, invoke(api, playbook, row, 'probe', ports=routes[row['id']],
                                            full_evidence=False))
                except Exception:
                    pass
        # On lost completion the server retains locks; no automatic retry.
        api.req(path+'complete/', 'POST', {'claim_token': token, 'outcome': 'failed'})


def execution_slot(api, playbook, stop, *, interval, mode):
    while not stop.is_set():
        try:
            job = api.req(QUEUE+'claim/', 'POST', {'mode': mode})['job']
        except Exception:
            print('Execution queue unavailable', flush=True)
            stop.wait(interval)
            continue
        if not job:
            stop.wait(interval)
            continue
        try:
            print(f"Execution {job['id']}: {job['mode']}", flush=True)
            execute(api, playbook, job)
        except Exception:
            print(f"Execution {job['id']}: completion unavailable; reservations retained", flush=True)
            stop.set()
            return 1
    return 0
