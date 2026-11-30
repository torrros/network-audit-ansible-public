"""Offline checks for the deliberately narrow AOS-CX bootstrap pilot."""
import importlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ansible" / "playbooks"))
cx = importlib.import_module("01_bootstrap_aoscx")


class BootstrapCXTests(unittest.TestCase):
    def test_delta(self):
        before = "Current configuration:\n!Version AOS-CX PL.10.16.1030\nhostname Test"
        key = "ssh-rsa AAAAB3 test"
        self.assertTrue(cx.key_delta_only(before, before, key))
        self.assertTrue(cx.key_delta_only(before, before + "\nuser admin authorized-key ssh-rsa AAAAB3", key))
        self.assertFalse(cx.key_delta_only(before, before + "\nuser admin authorized-key ssh-rsa AAAAB3\nno spanning-tree", key))
        self.assertFalse(cx.key_delta_only(before, before + "\nuser admin authorized-key ssh-rsa AAAAB4", key))

    def test_cli_body(self):
        text = "Test# show ssh authentication-method\r\n SSH publickey authentication : Enabled\r\nTest#"
        self.assertEqual(cx.cli_body(text, "show ssh authentication-method").strip(),
                         "SSH publickey authentication : Enabled")

    def test_explicit_rsa_rejection_does_not_retry_other_key_types(self):
        from unittest.mock import Mock, patch
        private = Mock()
        private.get_base64.return_value = "AAAAB3"
        client = Mock()
        client.connect.side_effect = cx.common.paramiko.AuthenticationException("rejected")
        with patch.object(cx.common, "validate_public_key", return_value="ssh-rsa AAAAB3"), \
             patch.object(cx.common.paramiko.RSAKey, "from_private_key_file", return_value=private), \
             patch.object(cx.common, "ssh_client", return_value=client):
            with self.assertRaises(cx.common.paramiko.AuthenticationException):
                cx.key_login("192.0.2.1", "Test")
        client.connect.assert_called_once()
        self.assertIs(client.connect.call_args.kwargs["pkey"], private)
        self.assertNotIn("key_filename", client.connect.call_args.kwargs)
        client.close.assert_called_once()

    def test_mismatched_key_pair_blocks_before_ssh(self):
        from unittest.mock import Mock, patch
        private = Mock()
        private.get_base64.return_value = "different"
        with patch.object(cx.common, "validate_public_key", return_value="ssh-rsa AAAAB3"), \
             patch.object(cx.common.paramiko.RSAKey, "from_private_key_file", return_value=private), \
             patch.object(cx.common, "ssh_client") as client:
            with self.assertRaises(cx.Refused):
                cx.key_login("192.0.2.1", "Test")
            client.assert_not_called()

    def test_password_fallback_only_in_apply(self):
        from unittest.mock import patch
        with patch.object(cx, "target", return_value=("Test", "192.0.2.1")), \
             patch.object(cx.common, "SSH_USER", "admin"), \
             patch.object(cx.common, "validate_public_key", return_value="ssh-rsa AAAAB3"), \
             patch.object(cx, "key_login", side_effect=cx.common.paramiko.AuthenticationException("rejected")), \
             patch.object(cx.common, "connect_password", side_effect=cx.common.BootstrapError("stop before CLI")) as connect:
            self.assertEqual(cx.run("Test", False), 1)
            connect.assert_not_called()
            with self.assertRaises(cx.common.BootstrapError):
                cx.run("Test", True)
            connect.assert_called_once_with("192.0.2.1")

    def test_pinned_target_rejects_changed_identity(self):
        from unittest.mock import patch
        device = {'id': 7, 'name': 'Test',
                  'device_type': {'manufacturer': {'slug': 'aruba'}, 'model': 'Aruba 6000'},
                  'platform': {'name': 'Aruba AOS-CX'},
                  'primary_ip4': {'address': '192.0.2.1/24'}}
        with patch.object(cx.inventory, 'fetch_devices', return_value=[device]):
            self.assertEqual(cx.target('Test', expected_id=7, expected_ip='192.0.2.1'),
                             ('Test', '192.0.2.1'))
            with self.assertRaises(cx.Refused):
                cx.target('Test', expected_id=8, expected_ip='192.0.2.1')
            with self.assertRaises(cx.Refused):
                cx.target('Test', expected_id=7, expected_ip='192.0.2.2')

    def test_platform_identity_not_firmware_allowlist(self):
        from unittest.mock import patch
        for version in ('PL.10.16.1030', 'PL.10.18.0001', 'PL.10.13.1000', 'PL.10.19.0001', 'PL.11.00.0001'):
            with patch.object(cx, 'read', return_value='AOS-CX\nVersion : ' + version):
                cx.verify_identity(None, 'Test#', 'Test')
            raw = 'Current configuration:\n!Version AOS-CX ' + version + '\nhostname Test'
            with patch.object(cx, 'read', return_value=raw):
                self.assertEqual(cx.config(None), raw)
        for output in ('OtherOS\nVersion : PL.10.19.0001', 'AOS-CX\nVersion :', 'Invalid input: show version'):
            with patch.object(cx, 'read', return_value=output):
                with self.assertRaises(cx.Refused):
                    cx.verify_identity(None, 'Test#', 'Test')

    def test_no_aaa_change(self):
        from unittest.mock import patch
        class Dummy:
            def __init__(self, output):
                self.output = output
        status = ("SSH publickey authentication : Enabled\n"
                  "SSH password authentication : Enabled\n"
                  "SSH two factor authentication : Disabled")
        with patch.object(cx, "read", return_value=status):
            cx.auth_ready(Dummy(status))
        with patch.object(cx, "read", return_value=status.replace("password authentication : Enabled", "password authentication : Disabled")):
            with self.assertRaises(cx.Refused):
                cx.auth_ready(Dummy(status))


if __name__ == "__main__":
    unittest.main()
