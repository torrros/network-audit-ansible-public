import sys
import unittest
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/combined_preflight.py').exists(), 'controller not in plugin archive')
class CombinedPreflightTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
        import combined_preflight as cp
        from planner.precheck import raw_hash
        self.cp = cp
        cp._cache.clear()
        self.raw = 'fixture'
        sha = raw_hash(self.raw)
        self.row = {'id': 13, 'name': 'CX', 'commands': ['fixture'], 'source_hash': sha,
                    'inventory': {'name': 'CX', 'ip': '192.0.2.1'}}
        self.source = {'inventory_name': 'CX', 'management_ip': '192.0.2.1',
                       'platform': 'aruba_aoscx', 'collected_utc': '2025-01-30T00:00:00Z',
                       'commands': {'show running-config': self.raw}, 'check_mode_ok': True}
        self.doc = {'schema_version': 2, 'fixture': True}
        self.job = {'id': 5, 'baseline': {'13': self.doc},
                    'preflight_refs': {'13': {'job_id': 8, 'snapshot_id': 22,
                    'sha256': sha, 'collected_at': '2025-01-30T00:00:00+00:00'}}}

    def remember(self):
        self.cp.remember(5, 8, self.row, 22, (self.source, self.doc))

    def test_exact_pinned_capture_consumed_once(self):
        self.remember()
        self.assertEqual(self.cp.take_capture(self.job, self.row), (self.source, self.doc))
        self.assertIsNone(self.cp.take_capture(self.job, self.row))

    def test_mismatch_or_missing_refs_forces_fresh_probe(self):
        for field, value in [('snapshot_id', 23), ('sha256', 'wrong'),
                             ('collected_at', '2025-01-30T00:00:01Z'), ('job_id', 9)]:
            self.remember()
            job = deepcopy(self.job)
            job['preflight_refs']['13'][field] = value
            self.assertIsNone(self.cp.take_capture(job, self.row))
        self.remember()
        self.assertIsNone(self.cp.take_capture({'id': 5}, self.row))
        self.remember()
        self.assertIsNone(self.cp.take_capture(self.job, dict(self.row, commands=['different'])))
        self.remember()
        self.assertIsNone(self.cp.take_capture(dict(self.job, baseline={'13': {}}), self.row))

    def test_expired_capture_and_failed_simulation_not_reused(self):
        with patch.object(self.cp, 'monotonic', return_value=1):
            self.remember()
        with patch.object(self.cp, 'monotonic', return_value=122):
            self.assertIsNone(self.cp.take_capture(self.job, self.row))
        self.source['check_mode_ok'] = False
        self.remember()
        self.assertIsNone(self.cp.take_capture(self.job, self.row))

    def test_combined_collection_uses_only_read_only_adapter_and_normal_ack(self):
        import execution_worker as w
        spec = {'run_id': 5, 'row': self.row, 'ports': ['1/1/23'], 'prefer_bulk': True}
        job = {'id': 8, 'device_id': 13, 'name': 'CX', 'platform': 'aruba_aoscx',
               'execution_preflight': spec}
        with patch.object(w, 'preflight_capture', return_value=(self.source, self.doc)) as probe, \
             patch.object(w, 'upload', return_value={'id': 22, 'device': 13,
                          'source_hash': self.row['source_hash']}):
            result = self.cp.collect_for_execution(Mock(), job, None)
        probe.assert_called_once()
        self.assertEqual(result['result'], 'ok')
        self.assertEqual(result['snapshot_id'], 22)
        self.assertEqual(self.cp.take_capture(self.job, self.row), (self.source, self.doc))
