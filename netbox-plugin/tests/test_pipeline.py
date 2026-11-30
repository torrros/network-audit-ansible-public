import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sync'))
from pipeline import config_key, identity_key, latest_docs, matched_remote, parse_edges, sanitize_config


class PipelineTests(unittest.TestCase):
    def sample(self, src, port, remote, remote_port, ip, selection='candidate'):
        return {'identity': {'inventory_name': src, 'management_ip': '203.0.113.21'},
                'collected_utc': '2025-01-01T00:00:00Z', 'observations': [{
                    'local_port': port, 'remote_port_canonical': remote_port, 'management_ips': [ip],
                    'resolved_device': remote, 'selection': selection, 'sys_name': remote,
                }]}

    def test_bidirectional(self):
        a = self.sample('A', '25', 'B', '26', '203.0.113.22')
        b = self.sample('B', '26', 'A', '25', '203.0.113.21')
        b['identity']['management_ip'] = '203.0.113.22'
        obs, edges = parse_edges([a, b])
        self.assertEqual(len(obs), 2)
        self.assertEqual(len(edges), 1)
        self.assertEqual(next(iter(edges.values()))['status'], 'verified')

    def test_one_way_remains_unconfirmed(self):
        obs, edges = parse_edges([self.sample('A', '25', 'Cisco', 'gi1/0/7', '192.0.2.40')])
        self.assertEqual(len(edges), 1)
        self.assertEqual(next(iter(edges.values()))['status'], 'candidate')

    def test_review_with_identified_target(self):
        a = self.sample('A', '1', 'B', '17', '203.0.113.22', 'review')
        b = self.sample('B', '17', 'A', '1', '203.0.113.21')
        b['identity']['management_ip'] = '203.0.113.22'
        self.assertEqual(len(parse_edges([a, b])[1]), 1)

    def test_excluded_not_imported(self):
        a = self.sample('A', '18', 'DESKTOP', 'foo', '203.0.113.23', 'excluded')
        self.assertEqual(len(parse_edges([a])[1]), 0)

    def test_truncated_remote_port_not_imported(self):
        a = self.sample('A', '25', 'Cisco', 'GigabitEthernet...', '192.0.2.40')
        self.assertEqual(len(parse_edges([a])[1]), 0)

    def test_config_redaction_by_allowlist(self):
        cfg = {'schema_version': 1, 'platform': 'aruba_aoss', 'identity': {'inventory_name':'A'},
               'vlans': {'38': {'tagged_ports':[25]}}, 'interfaces': {'25': {'tagged_vlans':[38]}},
               'snmp': {'community': 'sensitive'}, 'commands': {'show running-config':'password secret'},
               'unparsed': [{'text': 'password manager secret'}], 'metadata': {'raw_sha256':'a'*64}}
        safe = sanitize_config(cfg)
        self.assertNotIn('snmp', safe)
        self.assertNotIn('commands', safe)
        self.assertNotIn('unparsed', safe)
        self.assertEqual(safe['interfaces']['25']['tagged_vlans'], [38])
        self.assertEqual(config_key(cfg), 'a'*64)

    def test_safe_management_and_snmp_metadata(self):
        cfg = {'schema_version': 1, 'platform': 'aruba_aoss', 'management': {'max_vlans': 256,
               'tftp_client_enabled': False, 'unsupported_transceiver_allowed': True},
               'snmp': {'community_count': 2, 'community_privileges': ['operator', 'manager_unrestricted'],
                        'community': 'fake-secret', 'contact': 'private'}}
        safe = sanitize_config(cfg)
        self.assertEqual(safe['management'], cfg['management'])
        self.assertEqual(safe['snmp'], {'community_count': 2,
                         'community_privileges': ['operator', 'manager_unrestricted']})
        cfg['snmp']['community_privileges'] = ['fake-secret']
        self.assertNotIn('community_privileges', sanitize_config(cfg)['snmp'])

    def test_merge_cisco_ip_from_excluded_duplicate(self):
        doc = self.sample('A', '24', 'Cisco', 'gi1/0/13', '192.0.2.40')
        doc['observations'][0]['management_ips'] = []
        doc['observations'][0]['chassis_id'] = '02 00 00 00 00 03'
        doc['observations'].append({
            'local_port':'24', 'remote_port_canonical':'gi1/0/13',
            'selection':'excluded', 'management_ips':['192.0.2.40']
        })
        rows, _ = parse_edges([doc])
        self.assertEqual(rows[0]['remote_identity'], 'ip:192.0.2.40')
        self.assertTrue(rows[0]['obs']['ip_enriched_from_duplicate'])

    def test_duplicate_management_ip_fails_closed(self):
        a = self.sample('A', '1', 'B', '2', '203.0.113.22')
        b = self.sample('B', '2', 'A', '1', '203.0.113.21')
        with self.assertRaises(ValueError):
            parse_edges([a,b])

    def test_external_ip_identity(self):
        self.assertEqual(identity_key({'management_ips':['192.0.2.40']}), 'ip:192.0.2.40')


if __name__ == '__main__':
    unittest.main()
