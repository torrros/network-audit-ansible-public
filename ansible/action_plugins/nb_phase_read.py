"""Read-only RPC action for existing guarded phase playbooks."""
import json
import os
import stat

from ansible.plugins.action import ActionBase
from ansible.module_utils.connection import Connection

# Exact allowlists only. No arbitrary CLI, no write memory, no configuration mode.
READS = {
    'aruba_aoscx': frozenset((
        'no page', 'show running-config', 'checkpoint diff startup-config running-config',
        'show system', 'show version', 'show ssh authentication-method',
        'show vlan', 'show interface brief', 'show capacities-status vlan-count',
        'show lldp neighbor-info', 'show lldp neighbor-info detail',
    )),
    'aruba_aoss': frozenset((
        'no page', 'show running-config', 'show config status', 'show system',
        'show vlans', 'show interfaces brief', 'show lldp info remote-device',
        'show lldp info remote-device detail',
    )),
}


def read(connection, platform, commands):
    if (not isinstance(platform, str) or platform not in READS
            or not isinstance(commands, list) or not commands
            or len(commands) > len(READS[platform])
            or any(not isinstance(c, str) or c not in READS[platform] for c in commands)
            or len(set(commands)) != len(commands)):
        raise ValueError('disallowed-read')
    response = connection.run_commands(
        commands=[{'command': c} for c in commands], check_rc=True)
    if (not isinstance(response, list) or len(response) != len(commands)
            or any(not isinstance(v, str) or (c != 'no page' and not v.strip())
                   for c, v in zip(commands, response))):
        raise ValueError('incomplete-read')
    return response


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
        args = self._task.args
        try:
            if set(args) != {'platform', 'commands'}:
                raise ValueError('invalid-args')
            socket_path = self._connection.socket_path
            if not socket_path:
                raise ValueError('missing-socket')
            stdout = read(Connection(socket_path), args['platform'], args['commands'])
            record_socket(socket_path)
            return dict(result, changed=False, stdout=stdout)
        except Exception:
            # Fixed diagnostic, never exception text or raw configuration.
            return dict(result, failed=True, msg='Read-only phase RPC failed')
