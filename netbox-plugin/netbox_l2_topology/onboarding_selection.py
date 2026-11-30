"""Pure target selection shared by discovery and existing-device UI."""
DEVICE_OPERATIONS = {
    'bootstrap-test': 'bootstrap_platform',
    'bootstrap-apply': 'bootstrap_apply_supported',
    'configs': 'supported',
    'lldp': 'lldp_supported',
}


def select_targets(rows, selected, operation):
    flag = DEVICE_OPERATIONS.get(operation)
    if not flag:
        raise ValueError('Unknown device operation.')
    choices = {str(row['id']): row for row in rows if row.get(flag)}
    if not selected or len(selected) > 200 or len(set(selected)) != len(selected) or not set(selected) <= choices.keys():
        raise ValueError('Select 1–200 devices supporting this operation. Cisco 2960 supports Test SSH and configuration collection, not Bootstrap Apply or LLDP Sync.')
    # Keep the worker protocol unchanged; presentation fields are not targets.
    fields = ('id', 'name', 'ip', 'supported', 'lldp_supported',
              'bootstrap_platform', 'bootstrap_apply_supported', 'model')
    return [{key: choices[pk][key] for key in fields} for pk in selected]


def filter_rows(rows, query='', platform=''):
    query = query.strip().casefold()
    return [row for row in rows if (not platform or row['platform'] == platform)
            and (not query or any(query in str(row.get(key, '')).casefold()
                                 for key in ('name', 'ip', 'model', 'site')))]
