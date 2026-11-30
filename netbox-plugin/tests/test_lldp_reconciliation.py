"""Incremental LLDP sync: catalog resolution, promotion and repeatability."""
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'netbox_l2_sync'))
from pipeline import parse_edges
from netbox_sync import reconcile_observed_link, remote_interface, device_catalog


def doc(name='CX', port='1/1/24', remote='gi1/0/9'):
    return {'platform': 'aruba_aoscx',
            'identity': {'inventory_name': name, 'management_ip': '192.0.2.2' if name == 'CX' else '192.0.2.3'},
            'collected_utc': '2025-01-29T12:00:00Z',
            'observations': [{'local_port': port, 'remote_port_canonical': remote,
                              'management_ips': ['192.0.2.1'],
                              'sys_name': '(Core)Catalyst.example',
                              'capabilities_enabled': ['bridge', 'router'],
                              'selection': 'candidate'}]}


CATALOG = [{'name': 'Core', 'management_ip': '192.0.2.1', 'platform': 'cisco_ios'},
           {'name': 'CX', 'management_ip': '192.0.2.2', 'platform': 'aruba_aoscx'},
           {'name': 'CX2', 'management_ip': '192.0.2.3', 'platform': 'aruba_aoscx'}]


class CatalogTests(unittest.TestCase):
    def test_known_outside_scan_and_distinct_ports(self):
        obs, edges = parse_edges([doc(), doc('CX2', remote='gi1/0/4')], catalog=CATALOG)
        self.assertEqual([r['remote_device'] for r in obs], ['Core', 'Core'])
        self.assertEqual(len(edges), 2)
        self.assertTrue(all(e['status'] == 'candidate' for e in edges.values()))
        self.assertTrue(all(r['remote_platform'] == 'cisco_ios' for r in obs))

    def test_ambiguous_address_no_placeholder(self):
        self.assertEqual(parse_edges([doc()], catalog=CATALOG + [
            {'name': 'Other', 'management_ip': '192.0.2.1', 'platform': 'other'}]), ([], {}))

    def test_duplicate_names_no_placeholder(self):
        self.assertEqual(parse_edges([doc()], catalog=CATALOG + [
            {'name': 'Core', 'management_ip': '192.0.2.10', 'platform': 'other'}]), ([], {}))

    def test_conflicting_name_and_ip(self):
        capture = doc()
        capture['observations'][0]['sys_name'] = 'CX2'
        self.assertEqual(parse_edges([capture], catalog=CATALOG), ([], {}))

    def test_same_remote_port_conflict(self):
        _, edges = parse_edges([doc(), doc('CX2')], catalog=CATALOG)
        self.assertEqual(len(edges), 2)
        self.assertTrue(all(e['status'] == 'conflict' for e in edges.values()))

    def test_interface_alias_reuses_existing(self):
        api = Mock()
        iface = {'id': 50, 'device': {'id': 1}, 'name': 'GigabitEthernet1/0/9'}
        api.req.return_value = {'results': [iface], 'next': None}
        self.assertEqual(remote_interface(api, {'id': 1, 'name': 'Core'}, 'gi1/0/9',
                         'cisco_ios', {}, {}, create=True), iface)
        api.one.assert_not_called()

    def test_interface_alias_ambiguity_refuses(self):
        api = Mock()
        api.req.return_value = {'next': None, 'results': [
            {'id': 50, 'device': 1, 'name': 'GigabitEthernet1/0/9'},
            {'id': 51, 'device': 1, 'name': 'Gi1/0/9'}]}
        self.assertIsNone(remote_interface(api, {'id': 1, 'name': 'Core'}, 'gi1/0/9',
                          'cisco_ios', {}, {}, create=True))
        api.one.assert_not_called()

    def test_catalog_pagination_and_source_identity(self):
        api = Mock()
        a = {'id': 1, 'name': 'Core', 'primary_ip4': {'address': '192.0.2.1/24'},
             'device_type': {'manufacturer': {'slug': 'cisco'}}}
        b = {'id': 2, 'name': 'CX', 'primary_ip4': {'address': '192.0.2.2/24'}}
        api.req.side_effect = [{'results': [a], 'next': 'next'}, {'results': [b], 'next': None}]
        rows, devices = device_catalog(api, [doc()])
        self.assertEqual(rows[0]['platform'], 'cisco_ios')
        self.assertEqual(devices['Core']['id'], 1)
        self.assertEqual(api.req.call_args.kwargs['params']['offset'], 1)


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.old = {'id': 10, 'link_key': 'old', 'local_interface': 20, 'remote_interface': None,
                    'remote_endpoint': 5, 'remote_port': 'gi1/0/9', 'status': 'candidate',
                    'protocol': 'lldp', 'manual_lock': False, 'allow_automation': False, 'notes': 'keep'}
        self.new = {'link_key': 'new', 'local_interface': 20, 'remote_interface': 50,
                    'remote_endpoint': None, 'remote_port': '', 'status': 'candidate',
                    'protocol': 'lldp', 'last_seen': '2025-01-29T12:00:00Z'}
        self.api = Mock()
        self.api.counts = {}
        self.api.req.return_value = {'id': 5, 'identity_key': 'ip:192.0.2.1',
                                     'management_ip': '192.0.2.1', 'manual_lock': False}
        self.api.upsert.side_effect = lambda path, lookup, data, **kw: {**self.old, **data}
        self.pairs, self.keys = {}, {'old': self.old}

    def reconcile(self):
        return reconcile_observed_link(self.api, self.new, self.pairs, self.keys, set(),
                   remote_identity='ip:192.0.2.1', source_iface=20, remote_device=1,
                   remote_port='GigabitEthernet1/0/9', partial=True)

    def test_promote_and_repeat_without_new_link(self):
        self.reconcile()
        self.assertEqual(self.keys['old']['remote_interface'], 50)
        self.assertIsNone(self.keys['old']['remote_endpoint'])
        self.assertEqual(self.keys['old']['notes'], 'keep')
        self.assertEqual(self.keys['old']['id'], 10)
        self.assertEqual(self.pairs[(20, 50)]['id'], 10)
        self.reconcile()
        self.assertEqual(self.api.upsert.call_count, 2)
        self.assertTrue(all(c.args[1] == {'link_key': 'old'} for c in self.api.upsert.call_args_list))
        self.assertEqual(set(self.keys), {'old'})

    def test_locked_or_mismatched_endpoint_not_promoted(self):
        self.old['manual_lock'] = True
        self.reconcile()
        self.api.upsert.assert_not_called()
        self.old['manual_lock'] = False
        self.api.req.return_value['management_ip'] = '192.0.2.99'
        self.reconcile()
        self.api.upsert.assert_not_called()

    def test_occupied_remote_port_not_promoted(self):
        self.keys['occupied'] = {'id': 11, 'link_key': 'occupied', 'local_interface': 60,
                                'remote_interface': 50, 'protocol': 'lldp'}
        self.reconcile()
        self.api.upsert.assert_not_called()

    def test_partial_scan_does_not_refresh_reciprocal_evidence(self):
        self.old.update(remote_interface=50, remote_endpoint=None, status='verified', allow_automation=True)
        self.pairs[(20, 50)] = self.old
        self.reconcile()
        changes = self.api.upsert.call_args.args[2]
        self.assertNotIn('status', changes)
        self.assertNotIn('last_seen', changes)
        self.assertNotIn('allow_automation', changes)


if __name__ == '__main__':
    unittest.main()
