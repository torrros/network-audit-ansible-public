"""Minimal post-save proof is not a configuration snapshot."""
from planner.execution import Blocked, startup_clean
from planner.cx_execution import startup_clean as cx_startup_clean
from planner.precheck import raw_hash

STATUS_COMMAND = {
    'aruba_aoss': 'show config status',
    'aruba_aoscx': 'checkpoint diff startup-config running-config',
}
RAW_HEADER = {
    'aruba_aoss': 'Running configuration:',
    'aruba_aoscx': 'Current configuration:',
}


def minimal_commands(platform):
    return ('no page', 'show running-config', STATUS_COMMAND[platform])


def validate_minimal_save(source, platform, expected):
    """Fail closed; no parser inputs are synthesized from older captures."""
    commands = source.get('commands')
    if (source.get('platform') != platform
            or source.get('evidence_profile') != 'minimal-save'
            or source.get('scan_complete') is not False
            or not isinstance(commands, dict)
            or set(commands) != set(minimal_commands(platform))
            or any(not isinstance(v, str) for v in commands.values())):
        raise Blocked('unknown-output')
    raw = commands['show running-config']
    if RAW_HEADER[platform] not in raw or raw_hash(raw) != expected:
        raise Blocked('unexpected-change')
    clean = cx_startup_clean if platform == 'aruba_aoscx' else startup_clean
    if not clean(commands[STATUS_COMMAND[platform]]):
        raise Blocked('startup-dirty')
    return source, None


def use_minimal_save(device_id, write_ids, parallel_save):
    """Only omit parser evidence when a new final Sync probe is guaranteed."""
    if not write_ids or device_id not in write_ids:
        raise ValueError('No authorized save for device')
    return device_id != write_ids[-1] or (parallel_save and len(write_ids) > 1)



def reuse_candidate(rows, batch_size):
    """At most one full reduced capture; prefer CX in the final authorized batch."""
    from planner.execution import cx_row
    if len(rows) < 2 or batch_size < 2:
        return None
    start = ((len(rows)-1)//batch_size)*batch_size
    batch = rows[start:]
    return next((row['id'] for row in reversed(batch) if cx_row(row)), batch[-1]['id'])


def reusable_save(candidate, write_ids, captures, intervals):
    """Require post-save read dispatch after every other save returned verified.

    All monotonic timestamps originate on the same controller host, in this run.
    The candidate must carry a real parsed document, not minimal-save evidence.
    """
    if (candidate not in write_ids or set(write_ids) != set(captures)
            or set(write_ids) != set(intervals)):
        return None
    try:
        source, doc = captures[candidate]
        stamp = source.get('_post_save_started_ns')
        start, finish = intervals[candidate]
        if (not isinstance(doc, dict) or source.get('evidence_profile') == 'minimal-save'
                or type(stamp) is not int or not start <= stamp <= finish):
            return None
        if any(intervals[pk][1] > stamp for pk in write_ids if pk != candidate):
            return None
        return candidate
    except (KeyError, TypeError, ValueError):
        return None
