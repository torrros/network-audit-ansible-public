import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'ansible/playbooks/01_cisco_lldp.py').exists(),
                     'controller not in plugin archive')
class CiscoLLDPMaintenanceTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'ansible/playbooks'))
        self.m = importlib.import_module('01_cisco_lldp')

    def test_legacy_prompt_and_hostname(self):
        m = self.m
        p = m.last_prompt('(test-cisco-c)CatalystTest(config)#')
        self.assertEqual(p['host'], '(test-cisco-c)CatalystTest')
        self.assertTrue(m.hostname_matches(p['host'], 'test-cisco-c'))
        self.assertFalse(m.hostname_matches('(test-cisco-d)CatalystTest', 'test-cisco-c'))

    def test_configuration_headers_and_secret_drift(self):
        m = self.m
        config = '\n!\nhostname test-cisco-c\n!\nsnmp-server community fixture RO\n!\nend'
        run = m.config_body('Building configuration...\n\nCurrent configuration : 300 bytes'+config, 'running')
        startup = m.config_body('Using 300 out of 65536 bytes'+config, 'startup')
        self.assertEqual(run, startup)
        self.assertNotEqual(run, m.config_body('Using 300 out of 65536 bytes'+config.replace(' RO',' RW'), 'startup'))
        with self.assertRaises(m.Refused):
            m.config_body('Current configuration : 300 bytes\nhostname test-cisco-c', 'running')

    def test_lldp_delta_only(self):
        m = self.m
        before = ('hostname test-cisco-c', 'interface FastEthernet0/1', ' switchport mode access', 'end')
        after = (before[0], 'lldp run', *before[1:])
        self.assertTrue(m.only_lldp_delta(before, after))
        self.assertFalse(m.only_lldp_delta(before, (*after[:-1], 'snmp-server community fixture RW', 'end')))
        self.assertFalse(m.only_lldp_delta(before, before))
        self.assertTrue(m.only_lldp_delta((*before[:-1], 'no lldp run', 'end'), after))

    def test_lldp_status(self):
        m = self.m
        self.assertEqual(m.lldp_state('Global LLDP Information:\n Status: ACTIVE'), 'enabled')
        self.assertEqual(m.lldp_state('% LLDP is not enabled'), 'disabled')
        self.assertEqual(m.lldp_state('Status: INACTIVE'), 'disabled')
        with self.assertRaises(m.Refused):
            m.lldp_state('Total entries displayed: 0')

    def test_dirty_configuration_never_writes(self):
        session = Mock()
        with self.assertRaises(self.m.Refused):
            self.m.enable(session, '192.0.2.10', ('a',), ('b',))
        session.command.assert_not_called()

    def test_scope(self):
        from unittest.mock import patch as fixture_patch
        scope = fixture_patch.object(self.m, "TARGETS", {
            "192.0.2.10": "test-cisco-a",
            "192.0.2.20": "test-cisco-b",
        })
        scope.start()
        self.addCleanup(scope.stop)

        self.assertEqual(len(self.m.TARGETS), 2)
        self.assertNotIn('192.0.2.30', self.m.TARGETS)
        self.assertNotIn('192.0.2.32', self.m.TARGETS)
        self.assertNotIn('192.0.2.31', self.m.TARGETS)
