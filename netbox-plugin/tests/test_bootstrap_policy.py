"""Regression checks for independent SSH bootstrap authorization."""
import importlib
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
import bootstrap_policy as policy


class Cache:
    def __init__(self):
        self.values = {}
        self.timeout = None

    def set(self, key, value, timeout):
        self.values[key] = value
        self.timeout = timeout

    def get(self, key):
        return self.values.get(key)

    def delete(self, key):
        self.values.pop(key, None)


class BootstrapPolicyTests(unittest.TestCase):
    def test_server_explicit_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(policy.server_enabled())
        with patch.dict(os.environ, {'NETBOX_L2_BOOTSTRAP_LIVE': 'true'}):
            self.assertFalse(policy.server_enabled())
        with patch.dict(os.environ, {'NETBOX_L2_BOOTSTRAP_LIVE': '1'}):
            self.assertTrue(policy.server_enabled())

    def test_vlan_mode_never_authorizes_bootstrap(self):
        for mode in ('off', 'check', 'live'):
            self.assertFalse(policy.claim_live({'mode': mode}, True))
            self.assertFalse(policy.claim_live({'mode': mode, 'bootstrap_mode': 'off'}, True))
            self.assertFalse(policy.claim_live({'mode': mode, 'bootstrap_mode': 'live'}, False))
            self.assertTrue(policy.claim_live({'mode': mode, 'bootstrap_mode': 'live'}, True))

    def test_recent_controller_and_disabled_poll(self):
        cache = Cache()
        self.assertFalse(policy.controller_ready(cache))
        self.assertTrue(policy.publish_mode(cache, True))
        self.assertEqual(cache.timeout, 60)
        self.assertTrue(policy.controller_ready(cache))
        self.assertFalse(policy.publish_mode(cache, False))
        self.assertFalse(policy.controller_ready(cache))
        policy.publish_mode(cache, True)
        cache.delete(policy.CACHE_KEY)  # emulate expiry
        self.assertFalse(policy.controller_ready(cache))

    def test_cache_unavailable_fails_closed(self):
        cache = Mock()
        cache.set.side_effect = RuntimeError('fixture')
        cache.get.side_effect = RuntimeError('fixture')
        self.assertFalse(policy.publish_mode(cache, True))
        self.assertFalse(policy.controller_ready(cache))


@unittest.skipUnless((ROOT / 'netbox_l2_sync/onboarding_worker.py').exists(),
                     'controller source not in plugin archive')
class BootstrapControllerPolicyTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'netbox_l2_sync'))
        self.worker = importlib.import_module('onboarding_worker')

    def test_local_off_refuses_apply_before_io(self):
        api = Mock()
        with patch.object(self.worker, 'folder_for') as folder:
            with self.assertRaises(ValueError):
                self.worker.handle(api, {'operation': 'bootstrap-apply'}, None)
        folder.assert_not_called()
        api.req.assert_not_called()

    def test_live_dispatch_and_read_only_test_in_off_mode(self):
        job = {'id': 9, 'operation': 'bootstrap-apply'}
        api = Mock()
        dest = Mock()
        with patch.object(self.worker, 'folder_for', return_value=dest), \
             patch.object(self.worker, 'bootstrap', return_value={'outcome': 'ok'}) as run:
            self.worker.handle(api, job, None, 'live')
            run.assert_called_once_with(api, job, dest, apply=True)
            run.reset_mock()
            test_job = dict(job, operation='bootstrap-test')
            self.worker.handle(api, test_job, None, 'off')
            run.assert_called_once_with(api, test_job, dest, apply=False)

    def test_claim_payload_does_not_grant_legacy_live(self):
        from threading import Event
        stop = Event()
        api = Mock()
        def request(path, method, data):
            stop.set()
            return {'job': None}
        api.req.side_effect = request
        self.assertEqual(self.worker.onboarding_slot(api, None, stop, interval=2, bootstrap_mode='live'), 0)
        api.req.assert_called_once_with(self.worker.QUEUE + 'claim/', 'POST',
                                        {'mode': 'off', 'bootstrap_mode': 'live'})
