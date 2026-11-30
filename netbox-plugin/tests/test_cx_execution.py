import sys
import unittest
from copy import deepcopy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'netbox_l2_topology'))
from planner import cx_execution as cx
from planner.execution import Blocked
import test_cx_vlan_planner as fixtures


class CXExecutionTests(unittest.TestCase):
    def test_capacity_and_startup(self):
        text = ('System Capacities Status: Filter VLAN Count\n'
                'Capacities Status Name                                                                                       Value Maximum\n'
                '-----------------------------------------------------------------------------------------\n'
                'Number of VLANs currently configured                                                                              12     512')
        self.assertEqual(cx.capacity(text), (12, 512))
        self.assertEqual(cx.capacity(text.replace('\n', '\r\n')), (12, 512))
        self.assertTrue(cx.startup_clean('\nNo difference in configs.\n'))
        self.assertFalse(cx.startup_clean('Invalid input'))

    def test_capacity_rejects_incomplete_or_inconsistent_evidence(self):
        header = 'Capacities Status Name Value Maximum\n'
        row = 'Number of VLANs currently configured 12 512'
        for output in (
            None, '', row, header,
            'System Capacities: Filter VLAN Count\nCapacities Name Value\nMaximum number of VLANs supported in the system 512',
            header + row + '\n' + row,
            header + row + '\nInvalid input: vlan-count',
            header + 'Number of VLANs currently configured 513 512',
            header + 'Number of VLANs currently configured 12 4095',
        ):
            with self.subTest(output=output), self.assertRaises(Blocked):
                cx.capacity(output)
        self.assertEqual(cx.capacity(header + 'Number of VLANs currently configured 512 512'), (512, 512))

    def test_vlan_ranges_and_ports(self):
        text = 'VLAN Name Status Reason Type Interfaces\n1 DEFAULT_VLAN_1 up ok default 1/1/23-1/1/28\n900 VLAN900 down no_member_port static'
        self.assertEqual(cx.vlan_table(text)[1][1], {f'1/1/{i}' for i in range(23, 29)})
        self.assertEqual(cx.vlan_table(text)[900][1], set())
        self.assertEqual(cx.port_table('Port Native Mode Type Enabled Status\n1/1/23 1 trunk 1GbT yes up\nvlan40 -- -- -- yes up')['1/1/23']['up'], True)
        with self.assertRaises(Blocked):
            cx.vlan_table(text.replace('1/1/23-1/1/28', 'lag1'))

    def test_expected_implicit_and_access(self):
        case = fixtures.CXPlannerTests()
        case.setUp()
        row = case.build()['devices'][1]
        before = case.snaps[2]['normalized']
        after = cx.expected_document(before, row, 220)
        self.assertEqual(after['interfaces']['1/1/7']['untagged_vlan'], 220)
        self.assertEqual(after['vlans']['220']['tagged_ports'], ['1/1/23', '1/1/24'])
        self.assertTrue(cx.verify_membership(before, after, row, 220))
        drift = deepcopy(after)
        drift['interfaces']['1/1/24']['trunk_allowed_all'] = False
        with self.assertRaises(Blocked):
            cx.verify_membership(before, drift, row, 220)

    def test_expected_explicit_allowlist(self):
        case = fixtures.CXPlannerTests()
        case.setUp()
        row = case.build(source=None, local=True, ports=[], tagged_ports=['1/1/25'])['devices'][0]
        before = case.snaps[2]['normalized']
        after = cx.expected_document(before, row, 220)
        self.assertEqual(after['interfaces']['1/1/25']['allowed_vlans'], [1,29,40,220])
        self.assertTrue(cx.verify_membership(before, after, row, 220))


    def test_raw_scope_and_compact_vlan_ranges(self):
        case = fixtures.CXPlannerTests()
        case.setUp()
        row = case.build()['devices'][1]
        before = ('Current configuration:\n!Version AOS-CX PL.10.18.0001\n'
                  'hostname CX2\nuser admin group administrators password ciphertext TEST\n'
                  'vlan 1,29,40\ninterface 1/1/7\n    no shutdown\n    vlan access 29\n'
                  '    loop-protect\ninterface 1/1/23\n    vlan trunk native 1\n'
                  '    vlan trunk allowed all\n')
        after = before.replace('vlan 1,29,40\n', 'vlan 1,29,40\nvlan 220\n    name Cam\n')
        after = after.replace('vlan access 29', 'vlan access 220')
        self.assertTrue(cx.verify_raw_delta(before, after, row, 220))
        for changed in (after.replace('ciphertext TEST', 'ciphertext OTHER'),
                        after.replace('    loop-protect\n', ''),
                        after.replace('vlan trunk allowed all', 'vlan trunk allowed 1,29,40,220'),
                        after.replace('    name Cam', '    name Cam\n    dhcpv4-snooping')):
            with self.assertRaises(Blocked):
                cx.verify_raw_delta(before, changed, row, 220)

    def test_raw_explicit_allowlist_and_regeneration(self):
        case = fixtures.CXPlannerTests()
        case.setUp()
        from planner.approval import record
        preview = case.build(source=None, local=True, ports=[], tagged_ports=['1/1/25'])
        row = record({}, preview, case.devices)['plan']['devices'][0]
        self.assertEqual(cx.validate_forward_row(row), 220)
        before = ('Current configuration:\nvlan 1,29,40\ninterface 1/1/25\n'
                  '    vlan trunk native 1\n    vlan trunk allowed 1,29,40\n')
        after = before.replace('vlan 1,29,40\n', 'vlan 1,29,40\nvlan 220\n    name Cam\n')
        # Local plans use the effective name from their generated create action.
        name = next(c['after']['name'] for c in row['changes'] if c['action'] == 'create_vlan')
        after = after.replace('name Cam', 'name ' + name).replace('allowed 1,29,40', 'allowed 1,29,40,220')
        self.assertTrue(cx.verify_raw_delta(before, after, row, 220))
        row['commands'].append('write memory')
        with self.assertRaises(Blocked):
            cx.validate_forward_row(row)


    def test_command_blocks_preserve_repeated_exit_and_vlan_commands(self):
        from planner.aoscx import commands
        changes = [
            {'action': 'create_vlan', 'after': {'vid': 900, 'name': 'testansible'}},
            {'action': 'move_untagged', 'port': '1/1/21',
             'before': {'untagged': 121, 'tagged': []}, 'after': {'untagged': 900, 'tagged': []}},
            {'action': 'move_untagged', 'port': '1/1/22',
             'before': {'untagged': 121, 'tagged': []}, 'after': {'untagged': 900, 'tagged': []}},
        ]
        forward, inverse = commands(900, 'testansible', changes)
        row = {'changes': changes, 'commands': forward, 'rollback_commands': inverse}
        self.assertEqual(cx.command_blocks(row), [
            ['vlan 900', 'name testansible', 'exit'],
            ['interface 1/1/21', 'vlan access 900', 'exit'],
            ['interface 1/1/22', 'vlan access 900', 'exit'],
        ])
        row['commands'] = forward[:-1]
        with self.assertRaises(Blocked):
            cx.command_blocks(row)


    def test_inverse_blocks_and_exact_restore(self):
        from planner.execution import rollback_plan, restoration_target, verify_restored
        from planner.approval import record, digest
        case = fixtures.CXPlannerTests()
        case.setUp()
        payload = record({}, case.build(), case.devices)
        inverse = rollback_plan(payload, digest(payload), {'1': 'c'*64, '2': 'd'*64}, allow_cx=True)
        self.assertEqual([r['id'] for r in inverse['devices']], [2, 1])
        row = inverse['devices'][0]
        self.assertEqual(cx.command_blocks(row), [['interface 1/1/7', 'vlan access 29', 'exit'], ['no vlan 220']])
        before = case.snaps[2]['normalized']
        raw = ('Current configuration:\n!Version AOS-CX PL.10.18.0001\n'
               'hostname CX2\nvlan 1,29,40\ninterface 1/1/7\n    vlan access 29\n')
        target = restoration_target(raw, before)
        self.assertTrue(verify_restored(raw.replace('vlan 1,29,40', 'vlan 1\nvlan 29,40'), before, target))
        with self.assertRaises(Blocked):
            verify_restored(raw.replace('hostname CX2', 'hostname CX3'), before, target)
        drift = deepcopy(before)
        drift['management']['ssh_login'] = 'password'
        with self.assertRaises(Blocked):
            verify_restored(raw, drift, target)
        row['commands'].append('write memory')
        with self.assertRaises(Blocked):
            cx.command_blocks(row)

    def test_implicit_explicit_policy_remains_check_only(self):
        from planner.approval import record, digest
        from planner.execution import execution_mode_allowed, rollback_plan
        case = fixtures.CXPlannerTests()
        case.setUp()
        case.snaps[2]['normalized']['interfaces']['1/1/25']['allowed_vlans'].append(220)
        payload = record({}, case.build(), case.devices)
        self.assertTrue(execution_mode_allowed(payload['plan'], 'check', allow_cx_live=True))
        self.assertFalse(execution_mode_allowed(payload['plan'], 'live', allow_cx_live=True))
        with self.assertRaises(Blocked):
            rollback_plan(payload, digest(payload), {'1': 'c'*64, '2': 'd'*64}, allow_cx=True)
