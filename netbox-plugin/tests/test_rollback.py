import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.approval import digest
from planner.execution import (
    Blocked, rollback_plan, restoration_target, verify_restored, progress_allowed,
)


class RollbackTests(unittest.TestCase):
    def test_reverse_order_and_commands_bound_to_forward_digest(self):
        rows = [
            {'id': n, 'source_hash': 'a' * 64,
             'changes': [{'action': 'create_vlan', 'after': {'vid': 900, 'name': 'test'}}],
             'commands': ['vlan 900', 'name "test"', 'exit'],
             'rollback_commands': ['no vlan 900']}
            for n in (1, 2, 3)
        ]
        payload = {'record_version': 1, 'plan': {
            'status': 'preview', 'vlan': 900, 'vlan_name': 'test', 'devices': rows}}
        hashes = {str(n): 'b' * 64 for n in (1, 2, 3)}
        approved = digest(payload)
        inverse = rollback_plan(payload, approved, hashes)
        self.assertEqual([r['id'] for r in inverse['devices']], [3, 2, 1])
        self.assertEqual(inverse['devices'][0]['commands'], ['no vlan 900'])
        self.assertEqual(inverse['devices'][0]['source_hash'], 'b' * 64)
        self.assertEqual(digest(payload), approved)
        with self.assertRaises(Blocked):
            rollback_plan(payload, approved, {'1': 'b' * 64})
        altered = deepcopy(payload)
        altered['plan']['devices'][0]['rollback_commands'].append('write memory')
        with self.assertRaises(Blocked):
            rollback_plan(altered, digest(altered), hashes)
        events = [{'code': 'preflight-ok', 'device': n, 'stage': 'preflight'} for n in (1, 2, 3)]
        events += [{'code': 'neighbors-ok', 'device': None, 'stage': 'preflight'}]
        events += [{'code': 'check-mode-ok', 'device': n, 'stage': 'preflight'} for n in (1, 2, 3)]
        self.assertTrue(progress_allowed(inverse, events, 'apply-start', 3, 'applying'))
        self.assertFalse(progress_allowed(inverse, events, 'apply-start', 1, 'applying'))

    def test_restore_requires_original_membership_and_other_configuration(self):
        raw = 'hostname SW1\nvlan 77\n name Users\n untagged 24\n exit\nno telnet-server'
        doc = {'vlans': {'77': {'tagged_ports': [], 'untagged_ports': [24]}},
               'interfaces': {'24': {'untagged_vlan': 77, 'tagged_vlans': []}},
               'parse_stats': {'unsupported_statements': 0},
               'spanning_tree': {'disabled_vlans': [77]},
               'management': {'ssh': True}}
        target = restoration_target(raw, doc)
        self.assertTrue(verify_restored(raw.replace(' name Users', '  name Users'), doc, target))
        changed = deepcopy(doc)
        changed['management']['ssh'] = False
        with self.assertRaises(Blocked):
            verify_restored(raw, changed, target)
        changed = deepcopy(doc)
        changed['spanning_tree']['disabled_vlans'] = []
        with self.assertRaises(Blocked):
            verify_restored(raw, changed, target)
        with self.assertRaises(Blocked):
            verify_restored(raw.replace('no telnet-server', 'telnet-server'), doc, target)


if __name__ == '__main__':
    unittest.main()
