"""Synthetic AOS-CX and AOS-S bulk captures, no production identifiers."""
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'netbox_l2_sync'))
from parsers.aruba_lldp import parse_lldp_snapshot
from pipeline import parse_edges


def cx_capture(port='1/1/23', remote='26', chassis='02:00:00:00:00:01', peer='SwitchB',
               address='192.0.2.2', self_seen='No'):
    return {'platform': 'aruba_aoscx', 'scan_complete': True,
            'inventory_name': 'SwitchA', 'management_ip': '192.0.2.1',
            'collected_utc': '2025-01-29T12:00:00Z',
            'commands': {
                'show lldp neighbor-info': 'LLDP Neighbor Information\nTotal Neighbor Entries : 1\n'
                    + f'{"LOCAL-PORT":<12}{"CHASSIS-ID":<18}{"PORT-ID":<29}{"PORT-DESC":<29}{"TTL":<9}SYS-NAME\n'
                    + f'{port:<12}{chassis:<18}{remote:<29}{remote:<29}{"120":<9}{peer}\n',
                'show lldp neighbor-info detail': 'LLDP Neighbor Information\nTotal Neighbor Entries : 1\n'
                    f'Port : {port}\nNeighbor Entries : 1\nNeighbor Chassis-ID : {chassis}\n'
                    f'Neighbor Port-ID : {remote}\nNeighbor System-Name : {peer}\n'
                    f'Neighbor Management-Address : {address}\nNeighbor Port-Desc : {remote}\n'
                    'Neighbor System-Description : HP 2530 Switch\nChassis Capabilities Enabled : Bridge\n'
                    f'Neighbor Port VLAN ID : 1\nNeighbor Self-Seen : {self_seen}\n'}}


def aoss_capture():
    # A fixed-width table as emitted by the existing AOS-S collector.
    def line(local, mac, port, desc, name):
        return f'{local:<10} | {mac:<20}{port:<14}{desc:<14}{name}\n'
    summary = ('LLDP Remote Devices Information\n'
               + line('LocalPort', 'ChassisId', 'PortId', 'PortDescr', 'SysName')
               + line('26', '02 00 00 00 00 02', '1/1/23', '1/1/23', 'SwitchA'))
    detail = ('LLDP Remote Device Information Detail\n'
              'Local Port : 26\nChassisType : mac-address\nChassisId : 02 00 00 00 00 02\n'
              'PortType : interface-name\nPortId : 1/1/23\nSysName : SwitchA\n'
              'System Descr : HPE AOS-CX\nSystem Capabilities Enabled : bridge\n'
              'Remote Management Address\n Type : ipv4\n Address : 192.0.2.1\n')
    return {'platform': 'aruba_aoss', 'scan_complete': True,
            'inventory_name': 'SwitchB', 'management_ip': '192.0.2.2',
            'collected_utc': '2025-01-29T12:00:00Z',
            'commands': {'show lldp info remote-device': summary, 'bulk_detail': detail}}


class MixedLLDPTests(unittest.TestCase):
    def test_mixed_verified(self):
        a, b = map(parse_lldp_snapshot, (cx_capture(), aoss_capture()))
        obs, edges = parse_edges([a, b])
        self.assertEqual(len(obs), 2)
        self.assertEqual(len(edges), 1)
        self.assertEqual(next(iter(edges.values()))['status'], 'verified')

    def described_cisco_capture(self, shown='Example uplink description...', full='Example uplink description to test switch',
                                description='GigabitEthernet1/0/2'):
        source = cx_capture(remote='Gi1/0/2', peer='Core', address='192.0.2.3')
        cmds = source['commands']
        summary_key, detail_key = 'show lldp neighbor-info', 'show lldp neighbor-info detail'
        cmds[summary_key] = '\n'.join(cmds[summary_key].splitlines()[:-1]) + '\n' + (
            f'{"1/1/23":<12}{"02:00:00:00:00:01":<18}{shown:<29}{description:<29}{"120":<9}Core\n')
        cmds[detail_key] = (cmds[detail_key].replace('Neighbor Port-ID : Gi1/0/2', 'Neighbor Port-ID : ' + full)
                            .replace('Neighbor Port-Desc : Gi1/0/2', 'Neighbor Port-Desc : ' + description)
                            .replace('HP 2530 Switch', 'Cisco IOS Software, C3750 Software'))
        return source

    def test_cx_description_port_id(self):
        doc = parse_lldp_snapshot(self.described_cisco_capture())
        entry = doc['observations'][0]
        self.assertEqual(entry['remote_port_id'], 'Example uplink description to test switch')
        self.assertEqual(entry['remote_port_canonical'], 'gi1/0/2')
        self.assertEqual(entry['remote_port_source'], 'port_description')
        catalog = [{'name': 'Core', 'management_ip': '192.0.2.3', 'platform': 'cisco_ios'}]
        rows, edges = parse_edges([doc], catalog=catalog)
        self.assertEqual(rows[0]['remote_device'], 'Core')
        self.assertEqual(rows[0]['remote_port'], 'gi1/0/2')
        self.assertEqual(len(edges), 1)

    def test_cx_wrong_truncated_prefix(self):
        with self.assertRaises(ValueError):
            parse_lldp_snapshot(self.described_cisco_capture(shown='Different description...'))

    def test_cx_conflicting_physical_port_names(self):
        doc = parse_lldp_snapshot(self.described_cisco_capture(shown='Gi1/0/3', full='Gi1/0/3'))
        entry = doc['observations'][0]
        self.assertIsNone(entry['remote_port_canonical'])
        self.assertEqual(entry['reason'], 'ambiguous_remote_port')
        self.assertEqual(parse_edges([doc]), ([], {}))

    def test_cx_wrong_description_evidence(self):
        source = self.described_cisco_capture()
        key = 'show lldp neighbor-info detail'
        source['commands'][key] = source['commands'][key].replace('GigabitEthernet1/0/2', 'GigabitEthernet1/0/3')
        with self.assertRaises(ValueError):
            parse_lldp_snapshot(source)

    def test_cx_mismatch(self):
        source = cx_capture()
        source['commands']['show lldp neighbor-info detail'] = source['commands']['show lldp neighbor-info detail'].replace('Neighbor Port-ID : 26', 'Neighbor Port-ID : 27')
        with self.assertRaises(ValueError):
            parse_lldp_snapshot(source)

    def test_aoss_bulk_mismatch(self):
        source = aoss_capture()
        source['commands']['bulk_detail'] = source['commands']['bulk_detail'].replace('PortId : 1/1/23', 'PortId : 1/1/24')
        with self.assertRaises(ValueError):
            parse_lldp_snapshot(source)

    def test_cisco_distinct_ports(self):
        a = parse_lldp_snapshot(cx_capture(remote='Gi1/0/9', peer='Cisco', address='192.0.2.3'))
        raw = cx_capture(remote='Gi1/0/4', peer='Cisco', address='192.0.2.3')
        raw.update(inventory_name='SwitchC', management_ip='192.0.2.4')
        b = parse_lldp_snapshot(raw)
        obs, edges = parse_edges([a, b])
        self.assertEqual(len(edges), 2)
        self.assertTrue(all(e['status'] == 'candidate' for e in edges.values()))

    def test_self_seen(self):
        doc = parse_lldp_snapshot(cx_capture(self_seen='Yes'))
        self.assertEqual(doc['observations'][0]['selection'], 'excluded')
        self.assertEqual(parse_edges([doc])[1], {})

    def test_empty_cx(self):
        source = cx_capture()
        source['commands'] = {k: 'LLDP Neighbor Information\nTotal Neighbor Entries : 0\n' for k in source['commands']}
        self.assertEqual(parse_lldp_snapshot(source)['observations'], [])


class ExecutionBulkTests(unittest.TestCase):
    def setUp(self):
        import execution_worker
        self.worker = execution_worker
        self.row = {'id': 1, 'commands': ['vlan 900'], 'source_hash': 'a' * 64,
                    'inventory': {'name': 'SwitchA'}}
        self.plan = {'devices': [{'id': 1}, {'id': 2}], 'target': 2, 'target_ports': ['24'],
                     'path': [{'from': 1, 'to': 2, 'from_port': '25', 'to_port': '26', 'status': 'verified'}]}

    def capture(self, name, ip, local, remote, peer, peer_ip):
        def line(local, mac, port, desc, name):
            return f'{local:<10} | {mac:<20}{port:<14}{desc:<14}{name}\n'
        summary = ('LLDP Remote Devices Information\n'
                   + line('LocalPort', 'ChassisId', 'PortId', 'PortDescr', 'SysName')
                   + line(local, '02 00 00 00 00 01', remote, remote, peer))
        detail = ('LLDP Remote Device Information Detail\n'
                  f'Local Port : {local}\nChassisId : 02 00 00 00 00 01\n'
                  f'PortId : {remote}\nSysName : {peer}\nPortDescr : {remote}\n'
                  f'Remote Management Address\n Type : ipv4\n Address : {peer_ip}\n')
        return ({'inventory_name': name, 'management_ip': ip,
                 'commands': {self.worker.SUMMARY_LLDP: summary, self.worker.BULK_LLDP: detail, 'details': {}}},
                {'identity': {'hostname': name}})

    def captures(self):
        return {1: self.capture('SwitchA', '192.0.2.1', '25', '26', 'SwitchB', '192.0.2.2'),
                2: self.capture('SwitchB', '192.0.2.2', '26', '25', 'SwitchA', '192.0.2.1')}

    def test_execution_bulk_route(self):
        from unittest.mock import Mock
        report = Mock()
        captures = self.captures()
        self.worker.validate_neighbors(self.plan, captures, report)
        # Wrong remote port is rejected even if both tables agree.
        cmds = captures[1][0]['commands']
        for key in (self.worker.BULK_LLDP, self.worker.SUMMARY_LLDP):
            cmds[key] = cmds[key].replace('26', '27')
        with self.assertRaises(self.worker.Blocked):
            self.worker.validate_neighbors(self.plan, captures, report)

    def test_bulk_fallback_is_read_only(self):
        from unittest.mock import patch
        good = self.captures()[1]
        bad = self.captures()[1]
        bad[0]['commands'][self.worker.BULK_LLDP] = 'Invalid input: detail'
        with patch.object(self.worker, 'invoke', side_effect=[bad, good]) as invoke:
            self.assertIs(self.worker.preflight_capture(None, 'ansible-playbook', self.row, {'25'}), good)
            self.assertEqual([c.args[3] for c in invoke.call_args_list], ['probe_check', 'probe_check'])
            self.assertEqual([c.kwargs['bulk_lldp'] for c in invoke.call_args_list], [True, False])
            self.assertTrue(all(not c.kwargs.get('live') for c in invoke.call_args_list))

    def test_bulk_rejects_inconsistent_detail(self):
        from unittest.mock import Mock
        captures = self.captures()
        captures[1][0]['commands'][self.worker.BULK_LLDP] += '\nLocal Port : 28\n'
        with self.assertRaises(self.worker.Blocked):
            self.worker.validate_neighbors(self.plan, captures, Mock())


if __name__ == '__main__':
    unittest.main()
