#!/usr/bin/env python3
"""Controller-side read-only network_cli RPC timing; no arbitrary CLI argument."""
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from time import monotonic

from ansible.plugins.action import ActionBase
from ansible.module_utils.connection import Connection

COMMANDS = {
    'aruba_aoscx': (
        'no page', 'show running-config',
        'checkpoint diff startup-config running-config',
        'show system', 'show version', 'show ssh authentication-method',
        'show vlan', 'show interface brief', 'show capacities-status vlan-count',
        'show lldp neighbor-info', 'show lldp neighbor-info detail',
    ),
    'aruba_aoss': (
        'no page', 'show running-config', 'show config status',
        'show system', 'show vlans', 'show interfaces brief',
        'show lldp info remote-device', 'show lldp info remote-device detail',
    ),
}
CLEAN = {
    'aruba_aoscx': {'No difference in configs.'},
    'aruba_aoss': {
        'Running configuration is the same as the startup configuration.',
        'The running configuration matches the saved configuration.',
    },
}
HEADERS = {'aruba_aoscx': 'Current configuration:', 'aruba_aoss': 'Running configuration:'}


class ProfileError(ValueError):
    pass


def sample(connection, platform):
    """Time individual RPCs in one session; first call may include setup."""
    rounds = []
    hashes = []
    for _ in range(2):
        rows = []
        for index, command in enumerate(COMMANDS[platform]):
            started = monotonic()
            response = connection.run_commands(commands=[{'command': command}], check_rc=True)
            elapsed = monotonic() - started
            if not isinstance(response, list) or len(response) != 1 or not isinstance(response[0], str):
                raise ProfileError('invalid-response')
            output = response[0]
            if index != 0 and not output.strip():
                raise ProfileError('empty-response')
            if index == 1:
                if HEADERS[platform] not in output:
                    raise ProfileError('raw-header')
                hashes.append(hashlib.sha256(output.encode('utf-8')).hexdigest())
            if index == 2 and output.strip() not in CLEAN[platform]:
                raise ProfileError('startup-dirty')
            rows.append(dict(command=command, seconds=round(elapsed, 4),
                             bytes=len(output.encode('utf-8'))))
        rounds.append(rows)
    if len(hashes) != 2 or hashes[0] != hashes[1]:
        raise ProfileError('raw-changed')
    return dict(rounds=rounds, raw_sha256=hashes[0], startup_clean=True)


def capture_evidence(connection, platform, identity, *, full=True, allow_dirty=False):
    """Read-only evidence in the same schema/order as existing probes."""
    if type(full) is not bool or type(allow_dirty) is not bool:
        raise ProfileError('invalid-platform')
    commands = COMMANDS[platform]
    if platform == 'aruba_aoscx':
        commands = commands[:2] + commands[3:8] + (commands[2],) + (commands[8:] if full else ())
    elif not full:
        commands = commands[:4]
    responses = connection.run_commands(
        commands=[{'command': command} for command in commands], check_rc=True)
    if (not isinstance(responses, list) or len(responses) != len(commands)
            or any(not isinstance(value, str) for value in responses)):
        raise ProfileError('invalid-response')
    output = dict(zip(commands, responses))
    if any(not output[key].strip() for key in commands if key != 'no page'):
        raise ProfileError('empty-response')
    if HEADERS[platform] not in output['show running-config']:
        raise ProfileError('raw-header')
    status = COMMANDS[platform][2]
    if not allow_dirty and output[status].strip() not in CLEAN[platform]:
        raise ProfileError('startup-dirty')
    source = dict(platform=platform, inventory_name=identity['name'],
                  management_ip=identity['ip'],
                  collected_utc=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    if platform == 'aruba_aoscx':
        if ('AOS-CX' not in output['show version']
                or (full and any('LLDP Neighbor Information' not in output[key]
                                 for key in commands[-2:]))):
            raise ProfileError('invalid-response')
        source.update(schema_version=1, netbox_model=identity['model'],
                      scan_complete=full, evidence_profile='full' if full else 'reduced')
    else:
        output.pop('no page')
        output['details'] = {}
        source['check_mode_ok'] = False
    source['commands'] = output
    return source


def store_report(report):
    """Write only to the private controller directory created by profile_cli."""
    directory = os.environ['NETBOX_L2_CLI_PROFILE_DIR']
    if not os.path.isabs(directory):
        raise OSError('Invalid profile directory')
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dirfd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError('Unsafe profile directory')
        fd = os.open('profile.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dirfd)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(report, stream)
    finally:
        os.close(dirfd)


def record_socket(socket_path):
    """Best-effort local proof of the actual socket used by a successful read."""
    trace = os.environ.get('NETBOX_L2_SOCKET_TRACE_FILE')
    directory = os.environ.get('NETBOX_L2_SESSION_DIRECTORY')
    if not trace or not directory:
        return
    try:
        if os.path.dirname(socket_path) != directory:
            return
        info = os.lstat(socket_path)
        if not stat.S_ISSOCK(info.st_mode):
            return
        fd = os.open(trace, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as stream:
            stream.write(json.dumps([os.path.basename(socket_path), info.st_dev, info.st_ino])+'\n')
    except (OSError, TypeError, ValueError):
        pass


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        platform = self._task.args.get('platform')
        try:
            args = self._task.args
            if (not set(args) <= {'platform', 'capture', 'full', 'allow_dirty'}
                    or platform not in COMMANDS
                    or any(type(args[key]) is not bool
                           for key in ('capture', 'full', 'allow_dirty') if key in args)
                    or (not args.get('capture') and (args.get('allow_dirty') or not args.get('full', True)))):
                raise ProfileError('invalid-platform')
            socket_path = self._connection.socket_path
            if not socket_path:
                raise ProfileError('socket-unavailable')
            connection = Connection(socket_path)
            if args.get('capture') is True:
                values = task_vars or {}
                identity = {'name': values['inventory_hostname'],
                            'ip': values['ansible_host'], 'model': values['netbox_model']}
                report = capture_evidence(connection, platform, identity,
                                          full=args.get('full', True),
                                          allow_dirty=args.get('allow_dirty', False))
            else:
                report = sample(connection, platform)
            record_socket(socket_path)
        except ProfileError as exc:
            report = {'error': str(exc)}
        except Exception:
            report = {'error': 'rpc-failed'}
        try:
            store_report(report)
        except Exception:
            return dict(result, failed=True, profile_error='report-write-failed')
        if 'error' in report:
            return dict(result, failed=True, profile_error=report['error'])
        return dict(result, changed=False)
