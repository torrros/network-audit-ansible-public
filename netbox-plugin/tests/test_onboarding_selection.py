"""Regression coverage for selecting already registered switches."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[1] / 'netbox_l2_topology/onboarding_selection.py'
spec = importlib.util.spec_from_file_location('onboarding_selection', PATH)
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)


def row(pk, platform, name, ip, *, ssh=True, configs=True, lldp=True, apply=True):
    return dict(id=pk, name=name, ip=ip, platform=platform, site='site-a',
                model='Fixture', bootstrap_platform=platform if ssh else '',
                supported=configs, lldp_supported=lldp, bootstrap_apply_supported=apply)


class ExistingDeviceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.aruba = row(1, 'aruba_aoss', 'test-aruba', '192.0.2.60')
        self.cisco = row(2, 'cisco_ios', 'test-cisco', '192.0.2.70', lldp=False, apply=False)
        self.rows = [self.aruba, self.cisco]

    def test_mixed_read_only_selection(self):
        targets = selection.select_targets(self.rows, ['1', '2'], 'configs')
        self.assertEqual([t['id'] for t in targets], [1, 2])
        self.assertNotIn('site', targets[0])
        self.assertNotIn('platform', targets[0])
        self.assertEqual(selection.select_targets(self.rows, ['2'], 'bootstrap-test')[0]['ip'], self.cisco['ip'])

    def test_rejects_unsupported_operations(self):
        for operation in ('bootstrap-apply', 'lldp'):
            with self.assertRaises(ValueError):
                selection.select_targets(self.rows, ['1', '2'], operation)
            self.assertEqual(selection.select_targets(self.rows, ['1'], operation)[0]['id'], 1)

    def test_rejects_empty_duplicate_or_unknown(self):
        for ids in ([], ['1', '1'], ['3'], ['1'] * 201):
            with self.assertRaises(ValueError):
                selection.select_targets(self.rows, ids, 'configs')
        with self.assertRaises(ValueError):
            selection.select_targets(self.rows, ['1'], 'import-apply')

    def test_filters_name_ip_model_site_and_platform(self):
        self.assertEqual(selection.filter_rows(self.rows, self.cisco['name']), [self.cisco])
        self.assertEqual(selection.filter_rows(self.rows, '.60'), [self.aruba])
        self.assertEqual(selection.filter_rows(self.rows, 'fixture', 'cisco_ios'), [self.cisco])
        self.assertEqual(selection.filter_rows(self.rows, 'SITE-A'), self.rows)
        self.assertEqual(selection.filter_rows(self.rows, self.cisco['name'], 'aruba_aoss'), [])
