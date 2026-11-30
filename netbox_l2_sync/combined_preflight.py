"""Optional read-only evidence reuse within the current controller process.

The NetBox backup, not this cache, remains authoritative. Cache loss or expiry
only causes another read-only probe. No cache entry authorizes a write.
"""
from copy import deepcopy
from threading import Lock
from time import monotonic
from planner.approval import digest
from planner.execution import require
from planner.precheck import raw_hash
from netbox_sync import to_timestamp

MAX_AGE = 120
MAX_ENTRIES = 200
_lock = Lock()
_cache = {}


def _prune(now):
    for key in list(_cache):
        if now - _cache[key][0] > MAX_AGE:
            del _cache[key]
    while len(_cache) >= MAX_ENTRIES:
        del _cache[next(iter(_cache))]


def remember(run_id, job_id, row, snapshot_id, capture):
    now = monotonic()
    with _lock:
        _prune(now)
        _cache[(run_id, job_id)] = (now, digest(row), snapshot_id, deepcopy(capture))


def take_capture(job, row):
    ref = job.get('preflight_refs', {}).get(str(row['id']))
    if not isinstance(ref, dict):
        return None
    key = (job['id'], ref.get('job_id'))
    with _lock:
        entry = _cache.pop(key, None)
    if entry is None:
        return None
    try:
        stamp, row_digest, snapshot_id, capture = entry
        source, doc = capture
        raw = source['commands']['show running-config']
        if (monotonic()-stamp > MAX_AGE or digest(row) != row_digest
                or snapshot_id != ref['snapshot_id']
                or raw_hash(raw) != ref['sha256'] or ref['sha256'] != row['source_hash']
                or to_timestamp(source['collected_utc']) != to_timestamp(ref['collected_at'])
                or doc != job['baseline'][str(row['id'])]
                or (row['commands'] and source.get('check_mode_ok') is not True)):
            return None
        return capture
    except (ValueError, KeyError, TypeError):
        return None


def collect_for_execution(api, job, playbook):
    from execution_worker import preflight_capture, upload
    spec = job['execution_preflight']
    row = spec['row']
    require(row['id'] == job['device_id'] and row['name'] == job['name']
            and row['inventory']['name'] == job['name'], 'identity-mismatch')
    # preflight_capture only invokes probe/probe_check (never Apply or Save).
    capture = preflight_capture(api, playbook, row, spec['ports'],
                                prefer_bulk=spec['prefer_bulk'])
    source, doc = capture
    sha = raw_hash(source['commands']['show running-config'])
    stamp = to_timestamp(source['collected_utc'])
    require(source.get('inventory_name') == job['name']
            and source.get('management_ip') == row['inventory']['ip']
            and source.get('platform') == job['platform'], 'identity-mismatch')
    ack = upload(api, row, capture)
    require(isinstance(ack, dict) and type(ack.get('id')) is int
            and ack.get('device') == row['id'] and ack.get('source_hash') == sha,
            'sync-failed')
    # The ordinary collection finish endpoint pins the independent backup.
    # Cache insertion precedes finish so an immediately claimed run can find it.
    if sha == row['source_hash'] and (not row['commands'] or source.get('check_mode_ok') is True):
        remember(spec['run_id'], job['id'], row, ack['id'], capture)
    print(f"Job {job['id']}: combined preflight capture uploaded", flush=True)
    return {'result': 'ok', 'snapshot_id': ack['id'], 'source_hash': sha,
            'collected_at': stamp, 'normalized_digest': digest(doc)}
