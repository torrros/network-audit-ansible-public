"""Evidence-based audit and VLAN overlay across both Aruba platforms."""
import importlib.util
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'netbox_l2_topology' / 'network_display.py'
spec = importlib.util.spec_from_file_location('network_display_audit', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def cx():
    return {'platform': 'aruba_aoscx', 'parse_stats': {'unsupported_statements': 0},
            'interfaces': {'1/1/23': {'tagged_vlans': [40, 121], 'untagged_vlan': 1,
                                     'membership_known': True, 'admin_enabled': True}},
            'vlans': {'1': {'untagged_ports': ['1/1/23']},
                      '40': {'tagged_ports': ['1/1/23']}, '121': {'tagged_ports': ['1/1/23']}},
            'dhcp_snooping': {'enabled': True}, 'spanning_tree': {'enabled': False},
            'loop_protect': {'ports': []}, 'management': {'ssh_login': 'public-key + password'}}


def aoss():
    return {'platform': 'aruba_aoss', 'parse_stats': {'unsupported_statements': 0},
            'interfaces': {'26': {'tagged_vlans': [40, 121], 'untagged_vlan': 1}},
            'vlans': {'1': {'untagged_ports': [26]}, '40': {'tagged_ports': [26]},
                      '121': {'tagged_ports': [26]}}, 'loop_protect': {'ports': [26]},
            'management': {'ssh_login': 'public-key'}}


class MultiplatformAuditTests(unittest.TestCase):
    def test_mixed_vlan_overlay(self):
        self.assertEqual(m.link_state(m.membership(aoss(), '26', 40), m.membership(cx(), '1/1/23', 40)), 'tagged')
        self.assertEqual(m.link_state(m.membership(aoss(), '26', 1), m.membership(cx(), '1/1/23', 1)), 'untagged')
        self.assertEqual(m.link_state(m.membership(aoss(), '26', 40), m.membership(None, 'Gi1/0/9', 40)), 'unknown')

    def test_unknown_membership_and_mismatch(self):
        doc = cx()
        doc['interfaces']['1/1/23']['membership_known'] = False
        self.assertEqual(m.membership(doc, '1/1/23', 40), 'unknown')
        self.assertTrue(m.incomplete(doc))
        doc = cx()
        doc['interfaces']['1/1/23']['untagged_vlan'] = 40
        self.assertEqual(m.membership(doc, '1/1/23', 40), 'unknown')
        self.assertEqual(m.link_state('tagged', 'untagged'), 'mismatch')

    def test_unknown_port_panel(self):
        row = {'membership_known': False, 'untagged': None, 'tagged': []}
        self.assertEqual(m.port_panel([row])[0]['label'], 'Unknown')
        self.assertEqual(row['panel_text'], 'Unknown')

    def test_explicit_observed_audit(self):
        self.assertEqual(m.audit_states(cx()), {'dhcp': 'enabled', 'stp': 'disabled',
                         'loop': 'unknown', 'ssh': 'key_password'})
        self.assertEqual(m.audit_states(aoss()), {'dhcp': 'unknown', 'stp': 'unknown',
                         'loop': 'listed', 'ssh': 'key_only'})
        self.assertTrue(all(v == 'unknown' for v in m.audit_states({}).values()))

    def test_latest_snapshot_coverage(self):
        doc = cx()
        doc['parse_stats']['unsupported_statements'] = 1
        rows, total = m.configuration_coverage([(1, 'AOS-S', True), (2, 'CX', True),
                    (3, 'CX', True), (4, 'Other', False)], {1: aoss(), 2: doc})
        self.assertEqual(total, dict(total=4, eligible=3, collected=2, missing=2, eligible_missing=1, gaps=1))
        self.assertEqual(rows[1]['percent'], 50.0)
        self.assertEqual(rows[2]['eligible_missing'], 0)

    def test_audit_distribution_counts_unknown_not_missing(self):
        rows = m.audit_distribution([cx(), aoss()])
        self.assertEqual([s['count'] for s in rows[0]['states']], [1, 0, 1])
        self.assertEqual([s['count'] for s in rows[1]['states']], [0, 1, 1])
        self.assertTrue(all(sum(s['count'] for s in r['states']) == 2 for r in rows))
        self.assertEqual(m.configuration_coverage([], {}), ([], dict(total=0, eligible=0,
                         collected=0, missing=0, eligible_missing=0, gaps=0)))
