"""Canonical plan record and integrity fingerprint, independent of Django."""
import hashlib
import json
from copy import deepcopy


def digest(payload):
    data = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def record(inputs, result, devices):
    if result.get('status') != 'preview' or not result.get('devices') or not any(d['changes'] for d in result['devices']):
        raise ValueError('Only nonempty, unblocked previews can be saved')
    result = deepcopy(result)
    for row in result['devices']:
        device = devices[row['id']]
        row['inventory'] = {key: device[key] for key in ('name', 'ip', 'model', 'manufacturer', 'platform', 'active')}
    return {'record_version': 1, 'inputs': deepcopy(inputs), 'plan': result}


def display_plan(payload):
    result = deepcopy(payload['plan'])
    names = {row['id']: row['name'] for row in result['devices']}
    for hop in result.get('path', []):
        hop['from_name'] = names[hop['from']]
        hop['to_name'] = names[hop['to']]
    for row in result['devices']:
        row['ip'] = row['inventory']['ip']
        row['command_text'] = '\n'.join(row['commands'])
        row['rollback_text'] = '\n'.join(row['rollback_commands'])
    return result
