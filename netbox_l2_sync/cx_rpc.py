"""Controller-side selection: experimental path only for supported live CX rows."""
import os
import re


def supported_blocks(blocks):
    # Keep explicit trunk allowlist changes and unknown forms on the established
    # vendor path. The action independently validates its complete input.
    def vid(text):
        return bool(re.fullmatch(r'[1-9][0-9]{0,3}', text)) and int(text) <= 4094
    if not isinstance(blocks, list) or not blocks or len(blocks) > 29:
        return False
    for block in blocks:
        if not isinstance(block, list) or not all(isinstance(line, str) for line in block):
            return False
        if len(block) == 1 and block[0].startswith('no vlan ') and vid(block[0][8:]):
            continue
        if len(block) != 3 or block[2] != 'exit':
            return False
        head, body, _ = block
        if head.startswith('vlan ') and vid(head[5:]) and re.fullmatch(
                r'name [A-Za-z0-9][A-Za-z0-9_.-]{0,31}', body):
            continue
        if (re.fullmatch(r'interface 1/1/(?:[1-9]|1[0-9]|2[0-8])', head)
                and body.startswith('vlan access ') and vid(body[12:])):
            continue
        return False
    return True


def rpc_enabled(phase, blocks, *, live, fast_reads):
    if not live or not fast_reads or not supported_blocks(blocks):
        return False
    flags = {'apply_probe': 'NETBOX_L2_CX_RPC_APPLY',
             'save_probe': 'NETBOX_L2_CX_RPC_SAVE'}
    return phase in flags and os.environ.get(flags[phase]) == '1'
