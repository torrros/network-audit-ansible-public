"""Experimental live-only CX VLAN adapter using the established vendor CLI socket.

No ZTP, no arbitrary CLI, no automatic retry or save after apply failure.
Only VLAN creation/deletion and physical access VLAN moves are supported.
"""
import os
import re
from time import monotonic
from ansible.plugins.action import ActionBase
from ansible.module_utils.connection import Connection


def valid_vid(text):
    return bool(re.fullmatch(r'[1-9][0-9]{0,3}', text)) and 1 <= int(text) <= 4094


def validate_blocks(blocks):
    if not isinstance(blocks, list) or not blocks or len(blocks) > 29:
        raise ValueError('invalid-blocks')
    for block in blocks:
        if not isinstance(block, list) or not all(isinstance(line, str) for line in block):
            raise ValueError('invalid-block')
        if len(block) == 1 and block[0].startswith('no vlan ') and valid_vid(block[0][8:]):
            continue
        if len(block) != 3 or block[2] != 'exit':
            raise ValueError('invalid-block')
        head, body, _ = block
        if head.startswith('vlan ') and valid_vid(head[5:]) and re.fullmatch(
                r'name [A-Za-z0-9][A-Za-z0-9_.-]{0,31}', body):
            continue
        if (re.fullmatch(r'interface 1/1/(?:[1-9]|1[0-9]|2[0-8])', head)
                and body.startswith('vlan access ') and valid_vid(body[12:])):
            continue
        raise ValueError('invalid-block')


def checked_rpc(connection, commands):
    response = connection.run_commands(commands=[{'command': c} for c in commands], check_rc=True)
    if (not isinstance(response, list) or len(response) != len(commands)
            or any(not isinstance(item, str) for item in response)):
        raise ValueError('incomplete-write-response')
    # The installed terminal plugin checks CLI errors. Reject common additional
    # explicit failures as well; never echo device output into diagnostics.
    if any(re.search(r'(?im)^\s*(?:%?\s*(?:invalid input|invalid command|incomplete command|'
                     r'ambiguous command|error:|failed\b|permission denied|not authorized))', item)
           for item in response):
        raise ValueError('cli-rejected')


def apply_blocks(connection, blocks):
    validate_blocks(blocks)  # Validate ALL contexts before first write.
    for block in blocks:
        checked_rpc(connection, ['configure terminal', *block, 'end'])
    return [line for block in blocks for line in block]


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        args = self._task.args
        try:
            if (set(args) != {'phase', 'live_authorized', 'blocks'}
                    or args['live_authorized'] is not True or self._task.check_mode
                    or (task_vars or {}).get('ansible_network_os') != 'arubanetworks.aoscx.aoscx'
                    or os.environ.get('NETBOX_L2_CX_RPC_AUTHORIZED') != args['phase']):
                raise ValueError('unauthorized')
            phase = args['phase']
            path = self._connection.socket_path
            if not path:
                raise ValueError('missing-socket')
            connection = Connection(path)
            start = monotonic()
            if phase == 'apply_probe':
                commands = apply_blocks(connection, args['blocks'])
            elif phase == 'save_probe' and args['blocks'] == []:
                checked_rpc(connection, ['write memory'])
                commands = ['write memory']
            else:
                raise ValueError('invalid-phase')
            return dict(result, changed=True, commands=commands,
                        rpc_seconds=round(monotonic()-start, 4))
        except Exception:
            # A failed/uncertain write is fatal, never retry via a vendor module.
            return dict(result, failed=True, msg='Authorized CX write failed or uncertain')
