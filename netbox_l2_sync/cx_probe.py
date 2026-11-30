"""Read-only controller probe for one imported CX switch; never updates NetBox."""
import argparse
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
from time import monotonic
from pathlib import Path

from collect_worker import ROOT, target_inventory, run_process
from execution_context import load_inventory, validate_fresh_identity, phase_environment, run_scoped
from netbox_sync import NetBoxAPI, sanitize_config
from platform_registry import PLATFORMS, api_platform
from parsers.config_dispatch import parse_snapshot
from parsers.aoscx_lldp import capture_rows
from planner.cx_execution import capacity, startup_clean, operational, validate_forward_row, command_blocks, live_device
from planner.execution import Blocked
from planner.validation import membership_errors
from planner.precheck import raw_hash


BASE_READ_COMMANDS = (
    'no page', 'show running-config', 'show system', 'show version',
    'show ssh authentication-method', 'show vlan', 'show interface brief',
    'checkpoint diff startup-config running-config',
)
FULL_ONLY_COMMANDS = (
    'show capacities-status vlan-count', 'show lldp neighbor-info',
    'show lldp neighbor-info detail',
)


def evidence_commands(full_evidence):
    if type(full_evidence) is not bool:
        raise ValueError('Invalid evidence profile')
    return BASE_READ_COMMANDS + (FULL_ONLY_COMMANDS if full_evidence else ())


def validate_evidence(source, full_evidence):
    expected = evidence_commands(full_evidence)
    if (source.get('evidence_profile') != ('full' if full_evidence else 'reduced')
            or source.get('scan_complete') is not full_evidence
            or not isinstance(source.get('commands'), dict)
            or set(source['commands']) != set(expected)
            or any(not isinstance(source['commands'][key], str) for key in expected)):
        raise Blocked('unknown-output')


def socket_fingerprint(directory):
    """Observe local control sockets, never connect to or print their paths."""
    result = set()
    for item in Path(directory).iterdir():
        try:
            info = item.lstat()
            if stat.S_ISSOCK(info.st_mode):
                result.add((item.name, info.st_dev, info.st_ino))
        except FileNotFoundError:
            continue
    return result


def probe(api, playbook, row, *, phase='probe', expected='', live=False, full_evidence=True,
          profile_timing=False, ssh_type='paramiko', diagnostic_socket_dir=None, minimal_save=False,
          stamp_save=False):
    """Default read-only; phased operations are controller-internal only."""
    if phase not in ('probe', 'probe_check', 'apply_probe', 'save_probe'):
        raise ValueError('Unknown CX phase')
    evidence_commands(full_evidence)
    if stamp_save and (phase != 'save_probe' or not live or full_evidence or minimal_save):
        raise ValueError('Save stamp requires authorized reduced Save')
    if minimal_save and (phase != 'save_probe' or not live or full_evidence):
        raise ValueError('Minimal evidence is only for authorized reduced Save')
    if diagnostic_socket_dir is not None:
        if live or phase != 'probe' or ssh_type != 'paramiko':
            raise ValueError('Shared socket experiment is read-only Paramiko probe only')
        folder = Path(diagnostic_socket_dir)
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Unsafe diagnostic socket directory')
    if ssh_type not in ('paramiko', 'libssh'):
        raise ValueError('Unsupported SSH backend')
    if ssh_type != 'paramiko':
        if live or phase not in ('probe', 'probe_check'):
            raise ValueError('Alternative SSH backend is read-only')
        if importlib.util.find_spec('pylibsshext') is None:
            raise ValueError('ansible-pylibssh is not installed')
    if phase == 'probe_check' and not full_evidence:
        raise ValueError('Full evidence required for check mode')
    if phase != 'probe':
        validate_forward_row(row)
        if phase != 'probe_check' and (live is not True or os.environ.get('NETBOX_L2_CX_APPLY_LIVE') != '1'):
            raise ValueError('Live CX phase not authorized')
    if phase == 'probe_check' and live:
        raise ValueError('Simulation cannot be live')
    fast_reads = (os.environ.get('NETBOX_L2_FAST_PHASE_READS') == '1'
                  and phase != 'probe' and ssh_type == 'paramiko')
    profile_timing = (profile_timing or os.environ.get('NETBOX_L2_EXECUTION_PROFILE') == '1'
                      or os.environ.get('NETBOX_L2_CX_PROFILE') == '1')
    name, pk = row['inventory']['name'], row['id']
    inventory_start = monotonic()
    inv = load_inventory(lambda: json.loads(run_process(
        [sys.executable, str(ROOT/'ansible/inventory/inventory.py'), '--list'],
        timeout=60, capture=True)))
    profile = PLATFORMS['aruba_aoscx']
    static = target_inventory({'name': name, 'device_id': pk}, inv, group=profile['group'])
    host = static['all']['children'][profile['group']]['hosts'][name]
    inventory_elapsed = monotonic() - inventory_start
    identity_start = monotonic()
    dev = api.req(f'dcim/devices/{pk}/')
    if (api_platform(dev) != 'aruba_aoscx' or dev.get('name') != name
            or host['ansible_host'] != row['inventory']['ip']
            or (dev.get('primary_ip4') or {}).get('address', '').split('/')[0] != host['ansible_host']
            or host.get('ansible_network_os') != profile['network_os']
            or host.get('netbox_model') != row['inventory']['model']):
        raise ValueError('Device identity mismatch')
    validate_fresh_identity(dev, row, 'aruba_aoscx')
    identity_elapsed = monotonic() - identity_start
    with tempfile.TemporaryDirectory(prefix='nbcx-', dir='/tmp') as temp:
        path = Path(temp)
        inventory, extra, output = path/'inventory.json', path/'vars.json', path/'probe.json'
        diagnostic = path/'diagnostic.txt'
        timing_file = path/'timing.json'
        stamp_file = path/'save-stamp.json'
        inventory.write_text(json.dumps(static), encoding='utf-8')
        params = {'probe_file': str(output), 'full_evidence': full_evidence,
                  'ansible_network_cli_ssh_type': ssh_type, 'minimal_save': minimal_save}
        filename = '04_probe_vlan_aoscx.yml'
        rpc_write = False
        if phase != 'probe':
            from cx_rpc import rpc_enabled
            blocks = command_blocks(row)
            rpc_write = rpc_enabled(phase, blocks, live=live, fast_reads=fast_reads)
            filename = ('04_execute_vlan_aoscx_fast.yml' if fast_reads
                        else '04_execute_vlan_aoscx.yml')
            if rpc_write:
                filename = '04_execute_vlan_aoscx_rpc.yml'
            params.update(phase=phase, expected_hash=expected,
                          approved_commands=row['commands'], approved_blocks=blocks,
                          diagnostic_file=str(diagnostic), live_authorized=live,
                          profile_save=bool((profile_timing or stamp_save) and phase == 'save_probe'))
        extra.write_text(json.dumps(params), encoding='utf-8')
        env = dict(os.environ, ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=(
                       str(diagnostic_socket_dir) if diagnostic_socket_dir is not None else temp),
                   ANSIBLE_LOCAL_TEMP=str(path/'local'), ANSIBLE_HOST_KEY_CHECKING='True',
                   ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD='False', ANSIBLE_HOST_KEY_AUTO_ADD='False',
                   ANSIBLE_NETWORK_CLI_SSH_TYPE=ssh_type)
        env.pop('NETBOX_L2_CX_RPC_AUTHORIZED', None)
        if rpc_write:
            env['NETBOX_L2_CX_RPC_AUTHORIZED'] = phase
            print(f'CX authorized RPC write: {name} {phase}', flush=True)
        if fast_reads:
            from fast_phase import action_environment
            env = action_environment(env, ROOT, temp)
            print(f'CX fast phase reads: {name} {phase}', flush=True)
        if diagnostic_socket_dir is not None:
            # Keep the experiment short; no change to production idle timeout.
            env['ANSIBLE_PERSISTENT_CONNECT_TIMEOUT'] = '30'
        if profile_timing or stamp_save:
            from cx_timing import enable_callback
            env = enable_callback(env, ROOT, timing_file)
        env.pop('NETBOX_L2_SAVE_CAPTURE_STAMP_FILE', None)
        if stamp_save:
            env['NETBOX_L2_SAVE_CAPTURE_STAMP_FILE'] = str(stamp_file)
        env = phase_environment(env, ROOT, row, static, eligible=fast_reads and diagnostic_socket_dir is None)
        ansible_start = monotonic()
        try:
            run_scoped(run_process, [playbook, '-i', str(inventory), str(ROOT/'ansible/playbooks'/filename),
                         '-e', '@'+str(extra)], timeout=300, env=env)
        except Exception:
            # Report only fixed task labels, never CLI data or exception text.
            allowed = {
                'Require a single literal inventory target',
                'Require explicit phase authorization',
                'Re-read exact RAW and startup before any operation',
                'Guard operation against current RAW',
                'Simulate or apply approved CX commands without saving',
                'Require module command order to equal approved sequence',
                'Apply approved CX contexts through persistent CLI',
                'Require RPC command order to equal approved sequence',
                'Save only the separately verified running configuration',
                'Profile write memory only',
                'Require complete save capture',
                'Select fresh post-operation evidence',
                'Read live CX evidence',
                'Require complete capture',
                'Require check and save to preserve exact running RAW',
                'Store private probe on controller',
            }
            label = diagnostic.read_text(encoding='utf-8').strip() if diagnostic.is_file() else ''
            print('CX task:', label if label in allowed else 'unavailable (connection, timeout or controller error)', flush=True)
            raise
        ansible_elapsed = monotonic() - ansible_start
        parse_start = monotonic()
        source = json.loads(output.read_text(encoding='utf-8'))
        if (source.get('inventory_name') != name or source.get('management_ip') != host['ansible_host']
                or source.get('netbox_model') != host['netbox_model']):
            raise ValueError('Capture identity mismatch')
        if minimal_save:
            from save_evidence import validate_minimal_save
            _, doc = validate_minimal_save(source, 'aruba_aoscx', expected)
        else:
            validate_evidence(source, full_evidence)
            doc = sanitize_config(parse_snapshot(output))
        if stamp_save:
            from cx_timing import capture_started_ns
            source['_post_save_started_ns'] = capture_started_ns(stamp_file)
        if profile_timing:
            from cx_timing import report
            report(phase, source['evidence_profile'], inventory_elapsed, identity_elapsed,
                   ansible_elapsed, monotonic()-parse_start, timing_file, device=name)
        return source, doc


def main():
    from dotenv import load_dotenv
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('device', help='Exact NetBox inventory name')
    p.add_argument('--simulate-vlan', type=int, help='Read-only check mode for a local access VLAN candidate')
    p.add_argument('--port', help='Explicit down access port for the simulation')
    p.add_argument('--profile', action='store_true', help='Print sanitized per-task and controller timing')
    p.add_argument('--ssh-type', choices=('paramiko', 'libssh'), default='paramiko',
                   help='Read-only diagnostic SSH backend; worker always uses Paramiko')
    p.add_argument('--compare-persistent', action='store_true',
                   help='Read-only paired full probes using one isolated control-socket directory')
    p.add_argument('--compare-reduced', action='store_true',
                   help='Benchmark full and reduced read-only probes and require identical normalized data')
    args = p.parse_args()
    if (args.simulate_vlan is None) != (args.port is None):
        p.error('--simulate-vlan and --port must be supplied together')
    if args.compare_persistent and (args.ssh_type != 'paramiko' or args.simulate_vlan is not None
                                    or args.compare_reduced):
        p.error('--compare-persistent is a standalone Paramiko read-only benchmark')
    if args.ssh_type == 'libssh' and importlib.util.find_spec('pylibsshext') is None:
        p.error('libssh requires ansible-pylibssh in the controller venv')
    os.umask(0o077)
    load_dotenv(ROOT/'.env')
    api = NetBoxAPI(os.environ['NETBOX_URL'], os.environ['NETBOX_TOKEN'])
    phase = 'inventory'
    try:
        dev = api.one('dcim/devices/', {'name': args.device})
        if not dev or dev['name'] != args.device:
            raise ValueError('No unique device')
        row = {'id': dev['id'], 'inventory': {'name': dev['name'],
               'ip': (dev.get('primary_ip4') or {}).get('address', '').split('/')[0],
               'model': dev['device_type']['model']}}
        phase = 'capture'
        print('SSH backend:', args.ssh_type, flush=True)
        full_start = monotonic()
        source, doc = probe(api, shutil.which('ansible-playbook'), row,
                            profile_timing=args.profile, ssh_type=args.ssh_type)
        full_elapsed = monotonic() - full_start
        cmds = source['commands']
        # Print only sanitized scalar evidence, never configuration or credentials.
        phase = 'startup'
        print('Startup clean:', startup_clean(cmds['checkpoint diff startup-config running-config']), flush=True)
        phase = 'capacity'
        used, maximum = capacity(cmds['show capacities-status vlan-count'])
        print(f'VLAN capacity: {used}/{maximum}', flush=True)
        if used != len(doc['vlans']):
            raise ValueError('VLAN count mismatch')
        phase = 'operational'
        ports = operational(doc, cmds)
        print('Physical ports:', len(ports), 'up:', sum(p['up'] for p in ports.values()), flush=True)
        phase = 'lldp'
        _, detail = capture_rows(source)
        print('LLDP entries:', len(detail), flush=True)
        phase = 'membership'
        if membership_errors(doc, allow_cx=True) or doc.get('parse_stats', {}).get('unsupported_statements') != 0:
            raise ValueError('Incomplete parsed membership')
        print('RAW SHA-256:', raw_hash(cmds['show running-config']))
        if not startup_clean(cmds['checkpoint diff startup-config running-config']):
            print('BLOCKED: startup not confirmed')
            return 1
        print('READ_ONLY_PROBE_OK', flush=True)
        if args.compare_persistent:
            phase = 'persistent-benchmark'
            from planner.execution import require
            with tempfile.TemporaryDirectory(prefix='nbcp-', dir='/tmp') as shared:
                observations = []
                for _ in range(2):
                    start = monotonic()
                    captured, parsed = probe(api, shutil.which('ansible-playbook'), row,
                                             profile_timing=args.profile, diagnostic_socket_dir=shared)
                    elapsed = monotonic() - start
                    fingerprint = socket_fingerprint(shared)
                    require(parsed == doc and
                            raw_hash(captured['commands']['show running-config']) ==
                            raw_hash(cmds['show running-config']) and
                            startup_clean(captured['commands']['checkpoint diff startup-config running-config']),
                            'unexpected-change')
                    operational(parsed, captured['commands'])
                    capture_rows(captured)
                    require(capacity(captured['commands']['show capacities-status vlan-count']) == (used, maximum),
                            'unexpected-change')
                    observations.append((elapsed, fingerprint))
                first, second = observations
                print(f'Independent full probe: {full_elapsed:.2f}s')
                print(f'Shared directory cold: {first[0]:.2f}s; sockets: {len(first[1])}')
                print(f'Shared directory warm: {second[0]:.2f}s; sockets: {len(second[1])}')
                print('Same socket identity:', bool(first[1]) and first[1] == second[1])
                print('PERSISTENT_BENCHMARK_OK', flush=True)
        if args.compare_reduced:
            phase = 'reduced-evidence'
            from planner.execution import require
            reduced_start = monotonic()
            reduced, reduced_doc = probe(api, shutil.which('ansible-playbook'), row, full_evidence=False,
                                         profile_timing=args.profile, ssh_type=args.ssh_type)
            reduced_elapsed = monotonic() - reduced_start
            require(raw_hash(reduced['commands']['show running-config']) == raw_hash(cmds['show running-config'])
                    and reduced_doc == doc
                    and startup_clean(reduced['commands']['checkpoint diff startup-config running-config']),
                    'unexpected-change')
            print(f'Full probe: {full_elapsed:.2f}s ({len(cmds)} CLI commands)')
            print(f'Reduced probe: {reduced_elapsed:.2f}s ({len(reduced["commands"])} CLI commands)')
            print('REDUCED_EVIDENCE_OK', flush=True)
        if args.simulate_vlan is not None:
            phase = 'simulation-plan'
            from planner.core import plan
            from planner.graph import Topology
            from planner.approval import record
            from planner.execution import require
            pk = row['id']
            info = row['inventory']
            info.update(platform=(dev.get('platform') or {}).get('slug'),
                        manufacturer=(dev['device_type'].get('manufacturer') or {}).get('slug'),
                        active=(dev.get('status') or {}).get('value') == 'active')
            raw = cmds['show running-config']
            sha = raw_hash(raw)
            require(str(args.simulate_vlan) not in doc['vlans'], 'vlan-table-mismatch')
            require(args.port in ports and ports[args.port]['enabled'] and not ports[args.port]['up'],
                    'port-state')
            require(not any(e['local_port'] == args.port for e in detail), 'lldp-mismatch')
            snap = {'id': 0, 'platform': 'aruba_aoscx', 'parser_schema': 2,
                    'source_hash': sha, 'raw_available': True, 'normalized': doc,
                    'collected_at': source['collected_utc']}
            inputs = dict(vid=args.simulate_vlan, target=pk, ports=[args.port],
                          local=True, name='testansible')
            result = plan({pk: info}, {pk: snap}, Topology([], allow_cx=True), **inputs)
            require(result['status'] == 'preview', 'config-changed')
            selected = record(inputs, result, {pk: info})['plan']['devices'][0]
            live_device(selected, doc, raw, cmds, access_ports=[args.port], vid=args.simulate_vlan)
            phase = 'simulation'
            after_source, after_doc = probe(api, shutil.which('ansible-playbook'), selected,
                                            phase='probe_check', expected=sha, profile_timing=args.profile,
                                            ssh_type=args.ssh_type)
            require(after_source.get('check_mode_ok') is True
                    and raw_hash(after_source['commands']['show running-config']) == sha
                    and after_doc == doc
                    and startup_clean(after_source['commands']['checkpoint diff startup-config running-config']),
                    'unexpected-change')
            print('Approved candidate command count:', len(selected['commands']))
            print('Check mode: exact commands, RAW and startup unchanged')
            print('CX_CHECK_MODE_OK')
        return 0
    except Blocked as exc:
        # Blocked is used exclusively with fixed reason codes.
        print('BLOCKED:', phase, str(exc))
        return 1
    except Exception as exc:
        print('BLOCKED:', phase, type(exc).__name__)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
