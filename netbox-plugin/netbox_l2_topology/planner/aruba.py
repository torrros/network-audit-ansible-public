"""AOS-S CLI generator. Config-mode command previews, never executed here."""
import re
from .validation import valid_vid, physical_port


def safe_name(name):
    # Deliberately conservative subset; no quote/control-character injection.
    return isinstance(name, str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,31}', name))


def commands(vid, name, changes):
    if not valid_vid(vid) or not safe_name(name):
        raise ValueError('Invalid VLAN ID or name')
    forward, reverse = [], []
    created = False
    for change in changes:
        kind = change['action']
        if kind == 'create_vlan':
            forward.extend([f'vlan {vid}', f'name "{name}"', 'exit'])
            created = True
            continue
        port = change['port']
        if not physical_port(port):
            raise ValueError('Invalid physical port')
        if kind == 'add_tagged':
            forward.append(f'vlan {vid} tagged {port}')
            reverse.insert(0, f'no vlan {vid} tagged {port}')
        elif kind == 'move_untagged':
            old = change['before']['untagged']
            if not valid_vid(old) or old == vid:
                raise ValueError('Missing previous untagged VLAN')
            forward.append(f'vlan {vid} untagged {port}')
            reverse.insert(0, f'vlan {old} untagged {port}')
        else:
            raise ValueError('Unknown change operation')
    if created:
        reverse.append(f'no vlan {vid}')
    return forward, reverse
