"""Offline C1 scope and controller regression checks."""
import importlib
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
import platform_registry as registry


def device(name='test-cisco-01', ip='192.0.2.10', model='WS-C2960-24TT-L',
           role='access-switch'):
    return {'id': 42, 'name': name, 'status': {'value': 'active'},
            'primary_ip4': {'address': ip + '/24'}, 'role': {'slug': role},
            'platform': {'slug': 'cisco-ios', 'name': 'Cisco IOS'},
            'device_type': {'model': model, 'manufacturer': {'slug': 'cisco'}}}


class CiscoScopeTests(unittest.TestCase):
    def setUp(self):
        scope = patch.dict(
            registry.CISCO_PILOT,
            {"192.0.2.10": "test-cisco-01"},
            clear=True
        )
        scope.start()
        self.addCleanup(scope.stop)

    def test_pilot_only_and_read_only(self):
        self.assertEqual(registry.api_platform(device()), 'cisco_ios')
        for d in (device(ip='192.0.2.11'), device(ip='192.0.2.12'),
                  device(ip='192.0.2.13'), device(name='wrong'),
                  device(model='WS-C6509-E'), device(model='WS-C3750G-24T-S'),
                  device(model='WS-C2960X-24TS-L'), device(role='core-switch'),
                  device(role='')):
            self.assertEqual(registry.api_platform(d), '')
        self.assertEqual(registry.api_platform(dict(device(), status={'value': 'offline'})), '')
        p = registry.PLATFORMS['cisco_ios']
        self.assertTrue(p['bootstrap'])
        self.assertTrue(p['collect_config'])
        self.assertEqual(p['schema'], 3)
        for op in ('bootstrap_apply', 'collect_lldp',
                   'vlan_preview', 'vlan_check', 'vlan_execution'):
            self.assertFalse(p[op])
        for kind in ('aruba_aoss', 'aruba_aoscx'):
            self.assertTrue(registry.PLATFORMS[kind]['bootstrap_apply'])
            self.assertTrue(registry.PLATFORMS[kind]['collect_config'])
        self.assertFalse(registry.safe_name('cisco_2960', 'cisco_ios'))

    def test_model_and_api_scope_agree(self):
        d = SimpleNamespace(name='test-cisco-01', status='active', primary_ip4_id=1,
                            primary_ip4=SimpleNamespace(address='192.0.2.10/24'),
                            role=SimpleNamespace(slug='access-switch'),
                            platform=SimpleNamespace(slug='cisco-ios', name='Cisco IOS'),
                            device_type=SimpleNamespace(model='WS-C2960-24TT-L',
                                                        manufacturer=SimpleNamespace(slug='cisco')))
        self.assertTrue(registry.capable(d, 'bootstrap'))
        self.assertFalse(registry.capable(d, 'bootstrap_apply'))
        d.role.slug = 'core-switch'
        self.assertFalse(registry.capable(d, 'bootstrap'))


@unittest.skipUnless((ROOT/'ansible/inventory/inventory.py').exists(), 'controller not in plugin archive')
class CiscoControllerTests(unittest.TestCase):
    def setUp(self):
        scope = patch.dict(
            registry.CISCO_PILOT,
            {"192.0.2.10": "test-cisco-01"},
            clear=True
        )
        scope.start()
        self.addCleanup(scope.stop)
        sys.path.insert(0, str(ROOT/'ansible/inventory'))
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        self.inv = importlib.import_module('inventory')
        self.worker = importlib.import_module('onboarding_worker')

    def test_inventory_no_credentials_or_core(self):
        with patch.object(self.inv, 'fetch_devices', return_value=[device(), device(ip='192.0.2.12')]):
            inv = self.inv.build_inventory()
        self.assertEqual(inv['cisco_2960']['hosts'], ['test-cisco-01'])
        self.assertEqual(inv['aruba_switches']['hosts'], [])
        host = inv['_meta']['hostvars']['test-cisco-01']
        self.assertEqual(host['ansible_network_os'], 'cisco.ios.ios')
        self.assertNotIn('ansible_password', host)
        self.assertNotIn('ansible_ssh_private_key_file', host)

    def test_worker_blocks_apply_before_any_io(self):
        api = Mock()
        with patch.object(self.worker, 'execute') as execute:
            self.assertEqual(self.worker.bootstrap_cisco(api, {}, {}, None, apply=True), 'UNSUPPORTED')
        execute.assert_not_called()
        api.req.assert_not_called()

    def test_worker_password_ready_and_pinned_pid(self):
        with patch.object(self.inv, 'fetch_devices', return_value=[device()]):
            inv = self.inv.build_inventory()
        t = {'id': 42, 'name': 'test-cisco-01', 'ip': '192.0.2.10', 'bootstrap_platform': 'cisco_ios'}
        api = Mock()
        api.req.return_value = device()
        def execute(args, *, timeout, folder):
            self.assertIn('--test', args)
            self.assertIn('WS-C2960-24TT-L', args)
            self.assertNotIn('--apply', args)
            (folder/'controller.log').write_text('192.0.2.10 test-cisco-01 PASSWORD_READY: fixture\n')
            return 0
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.worker, 'execute', side_effect=execute):
            self.assertEqual(self.worker.bootstrap_cisco(api, t, inv, Path(tmp), apply=False), 'PASSWORD_READY')
        api.req.return_value = device(role='core-switch')
        with patch.object(self.worker, 'execute') as launch:
            with self.assertRaises(ValueError):
                self.worker.bootstrap_cisco(api, t, inv, None, apply=False)
            launch.assert_not_called()
