import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'netbox_l2_topology' / 'network_display.py'
spec = importlib.util.spec_from_file_location('network_display', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class NetworkDisplayTests(unittest.TestCase):
    def setUp(self):
        self.doc = {'parse_stats': {'unsupported_statements': 0},
                    'interfaces': {'25': {'tagged_vlans': [40], 'untagged_vlan': 1}},
                    'vlans': {'40': {'tagged_ports': [25]}, '1': {'untagged_ports': [25]}}}

    def test_membership(self):
        self.assertEqual(m.membership(self.doc, '25', 40), 'tagged')
        self.assertEqual(m.membership(self.doc, '25', 1), 'untagged')
        self.assertEqual(m.membership(self.doc, '25', 29), 'not listed')
        self.assertEqual(m.membership(self.doc, 'Trk1', 40), 'unknown')
        self.assertEqual(m.membership(None, '25', 40), 'unknown')

    def test_incomplete_and_conflict(self):
        self.doc['parse_stats']['unsupported_statements'] = 1
        self.assertEqual(m.membership(self.doc, '25', 29), 'unknown')
        self.doc['interfaces']['25']['tagged_vlans'] = []
        self.assertEqual(m.membership(self.doc, '25', 40), 'unknown')
        self.doc['interfaces']['25']['admin_enabled'] = False
        self.assertEqual(m.membership(self.doc, '25', 40), 'disabled')

    def test_states(self):
        self.assertEqual(m.link_state('tagged', 'untagged'), 'mismatch')
        self.assertEqual(m.link_state('tagged', 'unknown'), 'unknown')
        self.assertEqual(m.link_state('tagged', 'tagged'), 'tagged')
        self.assertEqual(m.link_state('not listed', 'not listed'), 'not listed')

    def test_vid(self):
        for v in ('', '0', '4095', 'x', '1.2', '１２'):
            self.assertIsNone(m.vlan_id(v))
        self.assertEqual(m.vlan_id('0040'), 40)

    def test_panel_modes(self):
        rows = [{'untagged': 29, 'tagged': [], 'admin': {'value': 'Disabled'}, 'dhcp': '—'}]
        self.assertEqual(m.port_panel(rows)[0]['label'], 'VLAN 29')
        self.assertEqual(m.port_panel(rows, 'admin')[0]['label'], 'Disabled')
        self.assertEqual(m.port_panel(rows, 'dhcp')[0]['label'], 'Not explicit')

    def test_panel_values_match_mode(self):
        rows = [{'untagged': 29, 'tagged': [40], 'admin': {'value': 'Disabled'},
                 'dhcp': 'Trusted', 'loop': 'Configured', 'learn_mode': 'limited-continuous'}]
        for mode, label in [('vlan', '29 · T'), ('admin', 'Disabled'), ('dhcp', 'Trusted'),
                            ('loop', 'Configured'), ('security', 'limited-continuous')]:
            m.port_panel(rows, mode)
            self.assertEqual(rows[0]['panel_text'], label)
        rows[0]['loop'] = '—'
        rows[0]['learn_mode'] = None
        for mode in ('loop', 'security'):
            m.port_panel(rows, mode)
            self.assertEqual(rows[0]['panel_text'], 'Not explicit')

    def test_documented_defaults_and_unknown(self):
        doc = {'platform': 'aruba_aoss', 'identity': {'firmware': 'YB.16.11.0021'},
               'parse_stats': {'unsupported_statements': 0},
               'interfaces': {'1': {'admin_enabled': None, 'dhcp_snooping_trust': None}},
               'dhcp_snooping': {'trusted_ports': []}, 'loop_protect': {'ports': []},
               'port_security': {}}
        row = {'port': '1', 'untagged': 29, 'tagged': [], 'admin': {'value': '—'},
               'dhcp': '—', 'loop': '—', 'learn_mode': None}
        self.assertTrue(m.defaults_supported(doc, '2530-24', 'aruba', True))
        self.assertFalse(m.defaults_supported(doc, '2530-24', 'aruba', False))
        self.assertFalse(m.defaults_supported(doc, '2540-24', 'aruba', True))
        result = m.effective_port(row, doc, True)
        self.assertEqual([result[k]['label'] for k in ('admin', 'dhcp', 'loop', 'security')],
                         ['Enabled', 'Untrusted', 'Disabled', 'continuous'])
        self.assertTrue(all(x['source'] == 'Default' for x in result.values()))
        self.assertEqual(m.effective_port(row, doc, False)['admin']['label'], 'Unknown')
        self.assertEqual(m.effective_port(row, doc, True, False)['loop']['label'], 'Unknown')
        row['admin']['value'] = 'Disabled'
        self.assertEqual(m.effective_port(row, doc, True)['admin']['source'], 'Explicit')
        row['effective'] = result
        m.port_panel([row], 'dhcp')
        self.assertEqual(row['panel_text'], 'Untrusted')
        self.assertEqual(row['panel_source'], 'Default')
        doc['parse_stats']['unsupported_statements'] = 1
        self.assertFalse(m.defaults_supported(doc, '2530-24', 'aruba', True))
