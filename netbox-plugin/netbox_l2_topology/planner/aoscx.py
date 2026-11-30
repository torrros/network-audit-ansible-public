"""AOS-CX CLI preview adapter. No connection or execution code."""
import re
from .validation import valid_vid, cx_port


def safe_name(name):
    return isinstance(name, str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}', name))


def commands(vid, name, changes):
    if not valid_vid(vid):
        raise ValueError('Invalid VLAN ID')
    forward, reverse = [], []
    created = False
    for change in changes:
        kind = change['action']
        if kind == 'create_vlan':
            if created or not safe_name(name):
                raise ValueError('Invalid new CX VLAN')
            forward.extend([f'vlan {vid}', f'name {name}', 'exit'])
            created = True
            continue
        port = change['port']
        if not cx_port(port):
            raise ValueError('Invalid CX physical port')
        if kind == 'implicit_tagged':
            if not created:
                raise ValueError('Implicit membership requires VLAN creation')
            continue
        if kind == 'move_untagged':
            old = change['before']['untagged']
            if not valid_vid(old) or old == vid:
                raise ValueError('Invalid previous access VLAN')
            add, undo = f'vlan access {vid}', f'vlan access {old}'
        elif kind == 'add_tagged':
            allowed = change['allowed_before']
            if (not isinstance(allowed, list) or not allowed or any(not valid_vid(v) for v in allowed)
                    or len(set(allowed)) != len(allowed) or vid in allowed):
                raise ValueError('Invalid previous explicit allowed list')
            add = 'vlan trunk allowed ' + ','.join(map(str, sorted(allowed + [vid])))
            undo = f'no vlan trunk allowed {vid}'
        else:
            raise ValueError('Unsupported CX action')
        forward.extend([f'interface {port}', add, 'exit'])
        reverse[0:0] = [f'interface {port}', undo, 'exit']
    if created:
        reverse.append(f'no vlan {vid}')
    return forward, reverse
