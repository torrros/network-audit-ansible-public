"""Compare full read-only probes, ignoring observation-only LLDP TTL changes."""
from planner import execution, cx_execution
from planner.precheck import raw_hash
from cx_probe import validate_evidence
from parsers.aoscx_lldp import capture_rows
from parsers.aruba_lldp import parse_bulk_details


def neighbors(rows):
    return sorted((str(r['local_port']), str(r['chassis_id']), str(r['remote_port_id']),
                   str(r.get('sys_name') or ''), str(r.get('port_description') or ''),
                   tuple(sorted(r.get('management_ips') or []))) for r in rows)


def evidence(platform, source, doc, *, full=True):
    out = source['commands']
    if platform == 'aruba_aoscx':
        validate_evidence(source, full)
        if not cx_execution.startup_clean(out['checkpoint diff startup-config running-config']):
            raise ValueError('Startup not clean')
        ports = cx_execution.operational(doc, out)
        if not full:
            return ports
        cap = cx_execution.capacity(out['show capacities-status vlan-count'])
        if cap[0] != len(doc['vlans']):
            raise ValueError('VLAN count mismatch')
        _, details = capture_rows(source)
        return cap, ports, neighbors(details)
    if not execution.startup_clean(out['show config status']):
        raise ValueError('Startup not clean')
    if not full:
        return None
    cap = execution.vlan_table(out['show vlans'])
    if set(cap[1]) != {int(v) for v in doc['vlans']}:
        raise ValueError('VLAN count mismatch')
    ports = execution.port_table(out['show interfaces brief'])
    _, details = parse_bulk_details(out['show lldp info remote-device'],
                                    out['show lldp info remote-device detail'])
    return cap, ports, neighbors(details)


def compare_capture(platform, baseline, candidate, *, name, ip, model, full=True):
    first, first_doc = baseline
    second, second_doc = candidate
    for source in (first, second):
        if (source.get('platform') != platform or source.get('inventory_name') != name
                or source.get('management_ip') != ip
                or (platform == 'aruba_aoscx' and source.get('netbox_model') != model)):
            raise ValueError('Capture identity mismatch')
    if set(first['commands']) != set(second['commands']):
        raise ValueError('Command set mismatch')
    sha = raw_hash(first['commands']['show running-config'])
    if (sha != raw_hash(second['commands']['show running-config']) or first_doc != second_doc
            or evidence(platform, first, first_doc, full=full) != evidence(platform, second, second_doc, full=full)):
        raise ValueError('Evidence mismatch')
    return sha
