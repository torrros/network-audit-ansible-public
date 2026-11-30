import sys
import unittest
from copy import deepcopy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.precheck import compare_records, raw_hash
from planner.approval import digest


class PrecheckTests(unittest.TestCase):
    def setUp(self):
        self.approved = {'record_version': 1, 'inputs': {'vid': 30}, 'plan': {
            'devices': [{'id': 1, 'snapshot_id': 12, 'collected_at': 'old',
                         'source_hash': 'a'*64, 'inventory': {'ip': '192.0.2.1'},
                         'commands': ['vlan 30'], 'rollback_commands': ['no vlan 30'],
                         'changes': [{'action': 'create_vlan'}]}],
            'path': [{'id': 14, 'from': 1, 'to': 2, 'from_port': '23', 'to_port': '25',
                      'automation': True, 'status': 'verified', 'direction': 'undetermined',
                      'last_seen': 'old', 'last_updated': 'old'}],
            'warnings': ['SW: snapshot older than 24 hours', 'Link 14: last observation older than 24 hours',
                         'Capacity unknown'], 'status': 'preview'}}
        self.fresh = deepcopy(self.approved)

    def test_identical_config_refresh(self):
        before = digest(self.approved)
        self.fresh['plan']['devices'][0].update(snapshot_id=99, collected_at='new')
        self.fresh['plan']['path'][0].update(last_seen='new', last_updated='new')
        self.fresh['plan']['warnings'] = ['Capacity unknown']
        self.assertFalse(compare_records(self.approved, self.fresh))
        self.assertEqual(before, digest(self.approved))

    def test_changed_hash_or_commands_or_identity(self):
        for field, value in [('source_hash', 'b'*64), ('commands', ['vlan 31']),
                             ('rollback_commands', []), ('inventory', {'ip': '192.0.2.2'}),
                             ('changes', [])]:
            fresh = deepcopy(self.approved)
            fresh['plan']['devices'][0][field] = value
            self.assertTrue(compare_records(self.approved, fresh))

    def test_changed_link(self):
        for field, value in [('automation', False), ('id', 15), ('from_port', '22'),
                             ('status', 'candidate'), ('direction', 'parent_to_child')]:
            fresh = deepcopy(self.approved)
            fresh['plan']['path'][0][field] = value
            self.assertTrue(compare_records(self.approved, fresh))

    def test_new_safety_warning(self):
        self.fresh['plan']['warnings'].append('Client connectivity may change')
        self.assertTrue(compare_records(self.approved, self.fresh))

    def test_raw_hash_exact(self):
        self.assertEqual(raw_hash('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertNotEqual(raw_hash('abc'), raw_hash('abc\n'))
