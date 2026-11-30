import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'ansible/playbooks/01_bootstrap_cisco.py').exists(),
                     'controller not in plugin archive')
class CiscoBootstrapTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'ansible/playbooks'))
        self.m = importlib.import_module('01_bootstrap_cisco')

    def test_version_and_ssh(self):
        m = self.m
        version = ('Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), '
                   'Version 12.2(44)SE, RELEASE SOFTWARE (fc1)\n'
                   'Model number : WS-C2960-24TT-L\n')
        self.assertEqual(m.parse_version(version),
                         {'model': 'WS-C2960-24TT-L', 'ios': '12.2(44)SE', 'image': 'C2960-LANBASEK9-M'})
        self.assertEqual(m.parse_ssh('SSH Enabled - version 2.0\nAuthentication retries: 3'), ('2.0', None))
        self.assertEqual(m.parse_ssh('SSH Enabled - version 1.99\nAuthentication methods:publickey,password'),
                         ('1.99', {'publickey', 'password'}))
        with self.assertRaises(m.lldp.Refused):
            m.parse_ssh('SSH Enabled - version 1.5')
        with self.assertRaises(m.lldp.Refused):
            m.parse_version('Aruba 2530')

    def test_missing_chain_not_proof_of_unsupported(self):
        self.assertFalse(self.m.key_chain_present(('hostname fixture', 'end')))
        self.assertTrue(self.m.key_chain_present(('hostname fixture', 'ip ssh pubkey-chain', 'end')))

    def test_explicit_no_publickey_vs_rejected_key(self):
        m = self.m
        p = m.common.paramiko
        client = Mock()
        with patch.object(m.common, 'ssh_client', return_value=client):
            client.connect.side_effect = p.BadAuthenticationType('fixture', ['password'])
            self.assertEqual(m.key_login('192.0.2.10', 'test-cisco-a', Mock(), password_identity=None),
                             'PUBLICKEY_NOT_OFFERED')
            client.connect.side_effect = p.AuthenticationException('fixture')
            self.assertEqual(m.key_login('192.0.2.10', 'test-cisco-a', Mock(), password_identity=None),
                             'KEY_NOT_ACCEPTED')
            self.assertFalse(client.connect.call_args.kwargs['allow_agent'])
            self.assertFalse(client.connect.call_args.kwargs['look_for_keys'])
            self.assertNotIn('password', client.connect.call_args.kwargs)

    def test_password_ready_is_read_only_even_when_startup_dirty(self):
        m = self.m
        from unittest.mock import patch as fixture_patch
        scope = fixture_patch.object(m, "TARGETS", {
            "192.0.2.10": "test-cisco-a",
            "192.0.2.20": "test-cisco-b",
        })
        scope.start()
        self.addCleanup(scope.stop)

        ip = '192.0.2.20'
        client = Mock()
        session = Mock(host='test-cisco-b')
        session.command.return_value = 'SSH Enabled - version 2.0'
        info = {'model': 'WS-C2960-24TT-L', 'ios': '12.2(44)SE', 'image': 'fixture'}
        with patch.object(m.common, 'connect_password', return_value=client), \
             patch.object(m.lldp, 'Session', return_value=session), \
             patch.object(m.lldp, 'identity'), \
             patch.object(m, 'parse_version', return_value=info), \
             patch.object(m.lldp, 'capture', return_value=(('hostname fixture',), ('other',))), \
             patch.object(m, 'key_login', return_value='KEY_NOT_ACCEPTED'):
            status, reason = m.run_one(ip, Mock())
        self.assertEqual(status, 'PASSWORD_READY')
        self.assertIn('startup=dirty', reason)
        self.assertIn('capability=UNCONFIRMED', reason)
        session.command.assert_called_once_with('show ip ssh')
        client.close.assert_called_once()

    def test_diagnostics_and_scope(self):
        m = self.m
        from unittest.mock import patch as fixture_patch
        scope = fixture_patch.object(m, "TARGETS", {
            "192.0.2.10": "test-cisco-a",
            "192.0.2.20": "test-cisco-b",
        })
        scope.start()
        self.addCleanup(scope.stop)

        self.assertEqual(m.diagnostic(m.common.paramiko.SSHException('Server not found in known_hosts')),
                         'HOST_KEY_UNKNOWN')
        self.assertEqual(m.diagnostic(m.common.paramiko.SSHException('Incompatible ssh peer')),
                         'SSH_ALGORITHM_MISMATCH')
        self.assertEqual(len(m.TARGETS), 2)
        self.assertNotIn('192.0.2.30', m.TARGETS)
