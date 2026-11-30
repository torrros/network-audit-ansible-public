"""Compare approved and freshly reconstructed plans without observation-only drift."""
from copy import deepcopy
from hashlib import sha256
import re
from .approval import digest


def raw_hash(raw):
    return sha256(raw.encode('utf-8')).hexdigest()


def temporal_warning(warning):
    return (warning.endswith(': snapshot older than 24 hours')
            or bool(re.fullmatch(r'Link \d+: (last observation older than 24 hours|missing or invalid observation timestamp)', warning)))


def semantic_record(payload):
    result = deepcopy(payload)
    plan = result['plan']
    for row in plan['devices']:
        # ID/time can change when the same RAW is collected again.
        row.pop('snapshot_id', None)
        row.pop('collected_at', None)
    for hop in plan['path']:
        hop.pop('last_seen', None)
        hop.pop('last_updated', None)
    plan['warnings'] = [w for w in plan['warnings'] if not temporal_warning(w)]
    return result


def compare_records(approved, fresh):
    if digest(semantic_record(approved)) != digest(semantic_record(fresh)):
        return ['Fresh plan differs from approved configuration, route, identity, commands or safety warnings.']
    return []
