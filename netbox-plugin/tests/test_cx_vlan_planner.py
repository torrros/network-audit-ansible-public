"""D1/D2: pure mixed-platform preview; never contact network equipment."""
import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.core import plan
from planner.graph import Topology
from planner.validation import membership_errors, snapshot_errors
from planner.approval import record
from planner.aoscx import commands
from test_vlan_planner import fixture, edge


def cx_fixture(i):
    device = {'name': f'CX{i}', 'platform': 'aruba-aos-cx', 'manufacturer': 'aruba',
              'model': '6000 24G 4F', 'active': True, 'ip': f'192.0.2.{i}'}
    def trunk(all_allowed):
        return {'untagged_vlan': 1, 'tagged_vlans': [29, 40], 'admin_enabled': True,
                'membership_known': True, 'l2_mode': 'trunk', 'native_vlan': 1,
                'native_tagged': False, 'trunk_allowed_all': all_allowed,
                'allowed_vlans': [] if all_allowed else [1, 29, 40]}
    doc = {'platform': 'aruba_aoscx', 'schema_version': 2,
           'identity': {'inventory_name': device['name'], 'hostname': device['name'],
                        'management_ip': device['ip'], 'firmware': 'PL.10.18.0001'},
           'parse_stats': {'unsupported_statements': 0}, 'management': {'management_vlan': 40},
           'interfaces': {'1/1/7': {'untagged_vlan': 29, 'tagged_vlans': [], 'admin_enabled': True,
                                   'membership_known': True, 'l2_mode': 'access'},
                          '1/1/23': trunk(True), '1/1/24': trunk(True), '1/1/25': trunk(False)},
           'vlans': {'1': {'untagged_ports': ['1/1/23', '1/1/24', '1/1/25'], 'tagged_ports': []},
                     '29': {'untagged_ports': ['1/1/7'], 'tagged_ports': ['1/1/23', '1/1/24', '1/1/25']},
                     '40': {'untagged_ports': [], 'tagged_ports': ['1/1/23', '1/1/24', '1/1/25'],
                            'ip_address': device['ip'] + '/24', 'ip_assignment': 'static'}}}
    return device, {'id': i, 'platform': 'aruba_aoscx', 'parser_schema': 2,
                    'source_hash': 'b' * 64, 'raw_available': True,
                    'collected_at': '2025-01-29T12:00:00+00:00', 'normalized': doc}


class CXPlannerTests(unittest.TestCase):
    def setUp(self):
        self.devices, self.snaps = {}, {}
        self.devices[1], self.snaps[1] = fixture(1, True)
        self.devices[2], self.snaps[2] = cx_fixture(2)
        self.graph = Topology([edge(11, 1, 26, 2, '1/1/23')], allow_cx=True)

    def build(self, **overrides):
        return plan(self.devices, self.snaps, self.graph, **dict(
            {'vid': 220, 'target': 2, 'source': 1, 'ports': ['1/1/7']}, **overrides))

    def test_mixed_route_all_trunks_implicit(self):
        baseline = deepcopy(self.snaps)
        result = self.build()
        self.assertEqual(result['status'], 'preview')
        self.assertTrue(result['cx_route'])
        a, b = result['devices']
        self.assertEqual(a['commands'], ['vlan 220 tagged 26'])
        self.assertEqual(b['commands'], ['vlan 220', 'name Cam', 'exit',
                                        'interface 1/1/7', 'vlan access 220', 'exit'])
        self.assertEqual(b['rollback_commands'], ['interface 1/1/7', 'vlan access 29', 'exit', 'no vlan 220'])
        implicit = [c for c in b['changes'] if c['action'] == 'implicit_tagged']
        self.assertEqual([c['port'] for c in implicit], ['1/1/23', '1/1/24'])
        self.assertTrue(any('off-path' in w for w in result['warnings']))
        self.assertEqual(self.snaps, baseline)
        payload = record({}, result, self.devices)
        self.assertTrue(payload['plan']['cx_route'])
        self.assertEqual(payload['plan']['devices'][1]['inventory']['platform'], 'aruba-aos-cx')

    def test_explicit_trunk_additive_and_inverse(self):
        result = self.build(source=None, local=True, ports=[], tagged_ports=['1/1/25'])
        self.assertEqual(result['status'], 'preview')
        row = result['devices'][0]
        self.assertIn('vlan trunk allowed 1,29,40,220', row['commands'])
        self.assertIn('no vlan trunk allowed 220', row['rollback_commands'])
        self.assertNotIn('vlan trunk allowed all', row['commands'])

    def test_existing_all_trunk_noop(self):
        result = self.build(vid=29, source=None, local=True, ports=[], tagged_ports=['1/1/24'])
        self.assertEqual(result['status'], 'noop')
        self.assertEqual(result['devices'][0]['commands'], [])

    def test_unknown_or_inconsistent_evidence_blocks(self):
        doc = self.snaps[2]['normalized']
        doc['interfaces']['1/1/24']['membership_known'] = False
        self.assertTrue(membership_errors(doc, allow_cx=True))
        self.assertEqual(self.build()['devices'], [])
        doc['interfaces']['1/1/24']['membership_known'] = True
        doc['interfaces']['1/1/24']['trunk_allowed_all'] = False
        self.assertEqual(self.build()['status'], 'blocked')

    def test_protected_and_mode_guard(self):
        self.assertEqual(self.build(vid=40)['status'], 'blocked')
        self.assertEqual(self.build(ports=['1/1/24'])['status'], 'blocked')
        result = self.build(source=None, local=True, ports=[], tagged_ports=['1/1/7'])
        self.assertEqual(result['status'], 'blocked')

    def test_legacy_execution_validation_still_rejects_cx(self):
        self.assertEqual(snapshot_errors(self.devices[2], self.snaps[2], preview=True), [])
        self.assertTrue(snapshot_errors(self.devices[2], self.snaps[2]))
        old_graph = Topology([edge(11, 1, 26, 2, '1/1/23')])
        self.assertEqual(old_graph.shortest_paths(1, 2), ([], False))

    def test_unsupported_statement_refuses_preview(self):
        self.snaps[2]['normalized']['parse_stats']['unsupported_statements'] = 1
        self.assertEqual(self.build()['status'], 'blocked')

    def test_command_injection_rejected(self):
        with self.assertRaises(ValueError):
            commands(220, 'bad\nwrite memory', [{'action': 'create_vlan'}])
        with self.assertRaises(ValueError):
            commands(220, 'Lab', [{'action': 'move_untagged', 'port': '1/1/7\nexit',
                                   'before': {'untagged': 29}}])

    def test_preexisting_explicit_allowlist_implicit(self):
        self.snaps[2]['normalized']['interfaces']['1/1/25']['allowed_vlans'].append(220)
        result = self.build()
        self.assertEqual(result['status'], 'preview')
        row = result['devices'][1]
        self.assertEqual([c['port'] for c in row['changes'] if c['action'] == 'implicit_tagged'],
                         ['1/1/23', '1/1/24', '1/1/25'])
        self.assertNotIn('interface 1/1/25', row['commands'])


    def test_mixed_approved_record_survives_unchanged_capture_refresh(self):
        from planner.precheck import compare_records
        inputs = dict(vid=220, target=2, source=1, ports=['1/1/7'])
        approved = record(inputs, self.build(), self.devices)
        self.snaps[2]['id'] = 99
        self.snaps[2]['collected_at'] = '2025-01-29T12:01:00+00:00'
        self.assertEqual(compare_records(approved, record(inputs, self.build(), self.devices)), [])

    def test_mixed_precheck_blocks_raw_drift(self):
        from planner.precheck import compare_records
        approved = record({}, self.build(), self.devices)
        self.snaps[2]['source_hash'] = 'c' * 64
        self.assertTrue(compare_records(approved, record({}, self.build(), self.devices)))

    def test_mixed_precheck_blocks_off_path_policy_change(self):
        from planner.precheck import compare_records
        approved = record({}, self.build(), self.devices)
        iface = self.snaps[2]['normalized']['interfaces']['1/1/24']
        iface.update(trunk_allowed_all=False, allowed_vlans=[1, 29, 40])
        fresh = record({}, self.build(), self.devices)
        self.assertTrue(compare_records(approved, fresh))

    def test_saved_cx_plan_cannot_be_executed_or_rolled_back(self):
        from planner.approval import digest
        from planner.execution import validate_payload, rollback_plan, Blocked
        payload = record({}, self.build(), self.devices)
        with self.assertRaises(Blocked):
            validate_payload(payload, digest(payload))
        with self.assertRaises(Blocked):
            rollback_plan(payload, digest(payload), {'1': 'c' * 64, '2': 'd' * 64})
