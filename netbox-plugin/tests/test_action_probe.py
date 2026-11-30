import os
import sys
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/action_probe.py').exists(), 'controller not in plugin archive')
class ActionProbeTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
        import execution_worker as worker
        import action_probe
        self.worker, self.ap = worker, action_probe

    def test_opt_in_probe_only(self):
        row = {'id': 13, 'inventory': {'name': 'fixture', 'platform': 'aruba-aos-cx'}}
        with patch.dict(os.environ, {'NETBOX_L2_ACTION_PROBE': '1', 'NETBOX_L2_CX_APPLY_LIVE': '1'}), \
             patch.object(self.ap, 'probe', return_value=('action', {})) as action, \
             patch('cx_probe.probe', return_value=('legacy', {})) as legacy:
            self.assertEqual(self.worker.invoke(Mock(), 'fixture', row, 'probe'), ('action', {}))
            for phase, live in [('probe_check', False), ('apply_probe', True), ('save_probe', True)]:
                self.assertEqual(self.worker.invoke(Mock(), 'fixture', row, phase, live=live), ('legacy', {}))
            action.assert_called_once()
            self.assertEqual(legacy.call_count, 3)

    def test_default_off_and_manual_full_aoss_keeps_legacy(self):
        cx = {'id': 13, 'inventory': {'name': 'fixture', 'platform': 'aruba-aos-cx'}}
        aoss = {'id': 15, 'inventory': {'name': 'fixture', 'platform': 'arubaos-switch'}}
        with patch.dict(os.environ, {'NETBOX_L2_ACTION_PROBE': '0'}), \
             patch.object(self.ap, 'probe') as action, \
             patch('cx_probe.probe', return_value=('legacy', {})):
            self.assertEqual(self.worker.invoke(Mock(), 'fixture', cx, 'probe'), ('legacy', {}))
            action.assert_not_called()
        with patch.dict(os.environ, {'NETBOX_L2_ACTION_PROBE': '1'}), \
             patch.object(self.ap, 'probe') as action, \
             patch.object(self.worker, 'inventory_for', side_effect=RuntimeError('legacy')):
            with self.assertRaisesRegex(RuntimeError, 'legacy'):
                self.worker.invoke(Mock(), 'fixture', aoss, 'probe', bulk_lldp=False)
            action.assert_not_called()
