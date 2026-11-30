"""Regression tests for existing device types with noncanonical slugs."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / 'netbox/import_devices.py'


@unittest.skipUnless(PATH.is_file(), 'controller source not in plugin archive')
class ImportDeviceTypeTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('import_devices_test', PATH)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.NETWORKS = {
            10: self.m.ipaddress.IPv4Network("192.0.2.0/24")
        }
        self.m.PROTECTED = set()
        self.rows = {k: [] for k in self.m.PATHS}
        self.rows['manufacturer'] = [{'id': 10, 'name': 'Aruba', 'slug': 'aruba'}]
        self.rows['platform'] = [{'id': 20, 'name': 'ArubaOS-Switch', 'slug': 'arubaos-switch', 'manufacturer': 10}]
        self.item = {'name': 'test-aruba-01', 'ip': '192.0.2.20', 'mgmt_vlan': 10,
                     'role': 'access-switch', 'raw_hostname': 'test-aruba-01', 'firmware': 'fixture',
                     'where': {'site': 'site-01', 'site_name': 'Test Site', 'location': 'location-01', 'location_name': 'Test Location'},
                     'identity': {'maker': ('Aruba', 'aruba'), 'platform': ('ArubaOS-Switch', 'arubaos-switch'),
                                  'model': '2530-24G', 'sku': 'J9776A', 'type_slug': 'j9776a'}}

    def plan(self, types):
        self.rows['device_type'] = types
        rows = self.rows
        class API:
            def all(self, kind):
                return rows[kind]
        planner = self.m.Planner(API())
        planner.build([self.item])
        return planner

    def test_reuses_matching_type_with_different_slug(self):
        p = self.plan([{'id': 30, 'manufacturer': {'id': 10}, 'model': '2530-24G',
                        'slug': 'aruba-2530-24g', 'part_number': 'J9776A'}])
        self.assertFalse(p.conflicts)
        actions = [a for a in p.actions if a['kind'] == 'device_type']
        self.assertEqual([(a['action'], a['ref']) for a in actions], [('EXISTS', 30)])
        dev = next(a for a in p.actions if a['kind'] == 'device')
        self.assertEqual(dev['payload']['device_type'], 30)

    def test_conflicting_sku_blocks_instead_of_create(self):
        p = self.plan([{'id': 30, 'manufacturer': 10, 'model': '2530-24G',
                        'slug': 'aruba-2530-24g', 'part_number': 'WRONG'}])
        self.assertTrue(any('part_number mismatch' in x for x in p.conflicts))
        self.assertFalse(any(a['kind'] in ('device_type', 'device') and a['action'] == 'CREATE' for a in p.actions))

    def test_ambiguous_matches_block(self):
        p = self.plan([{'id': 30, 'manufacturer': 10, 'model': '2530-24G',
                        'slug': 'aruba-2530-24g', 'part_number': 'J9776A'},
                       {'id': 31, 'manufacturer': 10, 'model': 'other',
                        'slug': 'j9776a', 'part_number': 'OTHER'}])
        self.assertTrue(any('multiple matches' in x for x in p.conflicts))

    def test_other_manufacturer_does_not_match(self):
        p = self.plan([{'id': 30, 'manufacturer': 99, 'model': '2530-24G',
                        'slug': 'j9776a', 'part_number': 'J9776A'}])
        self.assertFalse(p.conflicts)
        self.assertTrue(any(a['kind'] == 'device_type' and a['action'] == 'CREATE' for a in p.actions))
