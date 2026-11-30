import sys
import unittest
from copy import deepcopy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.approval import record, digest, display_plan


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {'vid': 30, 'target': 1, 'ports': ['7']}
        self.devices = {1: dict(name='SW1', ip='192.0.2.1', model='2530-24',
                               manufacturer='aruba', platform='arubaos-switch', active=True)}
        self.result = {'status': 'preview', 'vlan': 30, 'path': [], 'devices': [
            {'id': 1, 'name': 'SW1', 'changes': [{'action': 'create_vlan'}], 'commands': ['vlan 30'],
             'rollback_commands': ['no vlan 30'], 'source_hash': 'a'*64}]}

    def test_deterministic_and_immutable_copy(self):
        p = record(self.inputs, self.result, self.devices)
        h = digest(p)
        self.assertEqual(h, digest(dict(reversed(list(p.items())))))
        self.result['devices'][0]['commands'].append('exit')
        self.assertEqual(h, digest(p))
        self.assertNotEqual(h, digest(record(self.inputs, self.result, self.devices)))
        display_plan(p)['devices'][0]['commands'].clear()
        self.assertEqual(h, digest(p))

    def test_identity_and_hash_changes(self):
        p = record(self.inputs, self.result, self.devices)
        for field, value in [('ip', '192.0.2.2'), ('model', '2530-48')]:
            changed = deepcopy(self.devices)
            changed[1][field] = value
            self.assertNotEqual(digest(p), digest(record(self.inputs, self.result, changed)))
        self.result['devices'][0]['source_hash'] = 'b'*64
        self.assertNotEqual(digest(p), digest(record(self.inputs, self.result, self.devices)))

    def test_blocked_noop_and_empty_rejected(self):
        for status in ('blocked', 'noop', 'choose_path'):
            with self.assertRaises(ValueError):
                record(self.inputs, dict(self.result, status=status), self.devices)
        with self.assertRaises(ValueError):
            record(self.inputs, dict(self.result, devices=[]), self.devices)

    def test_display_route_names_and_commands(self):
        self.devices[2] = dict(self.devices[1], name='SW2', ip='192.0.2.2')
        self.result['devices'].append(dict(self.result['devices'][0], id=2, name='SW2'))
        self.result['path'] = [{'id': 14, 'from': 1, 'from_port': '23', 'to': 2, 'to_port': '25'}]
        p = record(self.inputs, self.result, self.devices)
        before = digest(p)
        view = display_plan(p)
        self.assertEqual(view['path'][0]['from_name'], 'SW1')
        self.assertEqual(view['path'][0]['to_name'], 'SW2')
        self.assertEqual(view['devices'][1]['ip'], '192.0.2.2')
        self.assertEqual(view['devices'][0]['command_text'], 'vlan 30')
        self.assertEqual(view['devices'][0]['rollback_text'], 'no vlan 30')
        self.assertNotIn('from_name', p['plan']['path'][0])
        self.assertEqual(before, digest(p))
