import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('onboarding_input',
    Path(__file__).resolve().parents[1] / 'netbox_l2_topology/onboarding_input.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class OnboardingInputTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        scope = patch.object(m, "NETWORKS", tuple(m.ipaddress.IPv4Network(p) for p in (
            "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
        scope.start()
        self.addCleanup(scope.stop)

    def test_deduplicated_text(self):
        self.assertEqual(m.addresses('198.51.100.10\n# note\n198.51.100.10\n203.0.113.2'),
                         ['198.51.100.10', '203.0.113.2'])

    def test_csv(self):
        self.assertEqual(m.addresses('Name,IP\na,192.0.2.2', csv_file=True), ['192.0.2.2'])

    def test_reject_unapproved_or_invalid(self):
        for text in ('', '198.51.100.0', '198.51.100.255', '127.0.0.1',
                     '198.51.100.0/24', '198.51.100.1; echo x', '::1'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                m.addresses(text)

    def test_count(self):
        with self.assertRaises(ValueError):
            m.addresses('\n'.join(f'{prefix}.{i}' for prefix in ('203.0.113', '198.51.100') for i in range(1, 255)))

    def test_rows_sanitized(self):
        rows = m.discovery_rows([{'ip': '198.51.100.10', 'snmp_status': 'responding',
            'hostname': 'switch', 'ssh_tcp_open': True, 'snmp_profile': 'secret',
            'error': 'raw secret'}], ['198.51.100.10'])
        self.assertNotIn('snmp_profile', rows[0])
        self.assertNotIn('error', rows[0])
        self.assertTrue(rows[0]['ssh_tcp_open'])

    def test_reject_unexpected_rows(self):
        with self.assertRaises(ValueError):
            m.discovery_rows([{'ip': '198.51.100.11', 'snmp_status': 'responding'}], ['198.51.100.10'])


if __name__ == '__main__':
    unittest.main()
