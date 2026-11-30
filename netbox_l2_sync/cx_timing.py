"""Controller timings; optional, sanitized and separate from execution decisions."""
import json
import math
import os
from pathlib import Path

LABELS = frozenset((
    'target-guard', 'authorization', 'raw-startup-guard', 'hash-assert',
    'include-contexts', 'config-module', 'config-rpc', 'command-order-assert',
    'write-memory', 'save-and-read-evidence', 'select-evidence',
    'read-evidence', 'capture-assert', 'post-hash-startup-assert',
    'store-capture', 'diagnostic', 'stop', 'other-task',
))


def enable_callback(env, root, destination):
    env = dict(env)
    callback_dir = str(root / 'ansible/callback_plugins')
    current = env.get('ANSIBLE_CALLBACK_PLUGINS', '')
    env['ANSIBLE_CALLBACK_PLUGINS'] = callback_dir + (os.pathsep + current if current else '')
    # Use only the private timing callback in this opt-in diagnostic run.
    env['ANSIBLE_CALLBACKS_ENABLED'] = 'nb_phase_timing'
    env['NETBOX_L2_TIMING_FILE'] = str(destination)
    return env


def safe_rows(path):
    try:
        rows = json.loads(Path(path).read_text(encoding='utf-8'))
        if not isinstance(rows, list) or len(rows) > 5000:
            return []
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {'task', 'seconds'}
                    or not isinstance(row['task'], str) or row['task'] not in LABELS
                    or type(row['seconds']) not in (float, int)
                    or not math.isfinite(row['seconds']) or not 0 <= row['seconds'] <= 300):
                return []
        return rows
    except (OSError, ValueError, TypeError):
        return []


def report(phase, profile, inventory, identity, ansible, parse, path, *, platform='CX', device=''):
    rows = safe_rows(path)
    lines = [f'{platform} PROFILE {phase}/{profile} {device}: inventory={inventory:.2f}s '
             f'identity={identity:.2f}s ansible={ansible:.2f}s parse={parse:.2f}s']
    if not rows:
        lines.append('  Task timings unavailable (callback not loaded or incomplete)')
    else:
        lines.extend(f'  {row["task"]}: {row["seconds"]:.3f}s' for row in rows)
        accounted = sum(row['seconds'] for row in rows)
        lines.append(f'  outside-task intervals: {max(0, ansible-accounted):.3f}s')
    print('\n'.join(lines), flush=True)



def capture_started_ns(path):
    """Optional controller-local lower bound; absence disables reuse."""
    try:
        value = json.loads(Path(path).read_text(encoding='utf-8'))
        return value if type(value) is int and value > 0 else None
    except (OSError, ValueError, TypeError):
        return None
