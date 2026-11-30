import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'netbox_l2_topology' / 'config_display.py'
spec = importlib.util.spec_from_file_location('config_display', path)
display = importlib.util.module_from_spec(spec)
spec.loader.exec_module(display)


class ConfigDisplayTests(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(display.ranges([28, 25, 26, 27, 1, 2, 4, 4]), '1–2, 4, 25–28')
        self.assertEqual(display.ranges([]), '—')
        self.assertEqual(display.ranges([1, 3, 'Trk1']), '1, 3, Trk1')

    def test_unknown_is_not_disabled(self):
        self.assertEqual(display.field('Status', None)['value'], '—')
        self.assertEqual(display.field('Status', False)['value'], 'Disabled')
        self.assertEqual(display.trust(None), '—')
        self.assertEqual(display.trust(False), 'Untrusted')

    def test_display(self):
        doc = {'vlans': {'29': {'tagged_ports': [25, 26], 'untagged_ports': [1, 2]}},
               'interfaces': {'25': {'tagged_vlans': [29], 'dhcp_snooping_trust': True},
                              '1': {'untagged_vlan': 29}},
               'loop_protect': {'ports': [1]},
               'port_security': {'1': {'learn_mode': 'limited-continuous'}}}
        result = display.build_display(doc)
        self.assertEqual(result['vlans'][0]['tagged'], '25–26')
        self.assertEqual(result['ports'][0]['port'], '1')
        self.assertEqual(result['ports'][0]['loop'], 'Configured')
        self.assertEqual(result['ports'][0]['learn_mode'], 'limited-continuous')
        self.assertEqual(result['ports'][1]['loop'], '—')
        self.assertEqual(result['ports'][1]['dhcp'], 'Trusted')
        self.assertEqual(result['ports'][1]['tagged'], [29])

    def test_diff(self):
        lines = display.diff_lines('a\nb\n', 'a\nc\n', 1, 2)
        self.assertIn({'kind': 'removed', 'text': '-b'}, lines)
        self.assertIn({'kind': 'added', 'text': '+c'}, lines)
        self.assertEqual(display.diff_lines('a', 'a', 1, 2), [])

    def test_empty_legacy(self):
        result = display.build_display({})
        self.assertEqual(result['ports'], [])
        self.assertEqual(result['vlans'], [])
        self.assertIsNone(result['unsupported'])


    def test_port_security_limit_display(self):
        result = display.build_display({'port_security': {
            '10': {'learn_mode': 'limited-continuous', 'address_limit': 4},
            '11': {'learn_mode': 'limited-continuous'}}})
        self.assertEqual(result['port_security'][0]['address_limit'], 4)
        self.assertIsNone(result['port_security'][1]['address_limit'])


    def test_extended_security_display(self):
        result = display.build_display({'dhcp_snooping': {'max_bindings': {'1': 20}},
                                       'loop_protect': {'receiver_actions': {'2': 'recv-disable'}},
                                       'port_security': {'1': {'action': 'send-alarm',
                                                         'mac_addresses': ['001122-334455']}}})
        self.assertEqual(result['port_security'][0]['action'], 'send-alarm')
        self.assertEqual(result['port_security'][0]['mac_addresses'], '001122-334455')
        groups = {g['title']: g['fields'] for g in result['security_groups']}
        self.assertEqual(groups['DHCP max bindings per port'][0]['value'], 20)
        self.assertEqual(groups['Loop Protect receiver actions'][0]['value'], 'recv-disable')
