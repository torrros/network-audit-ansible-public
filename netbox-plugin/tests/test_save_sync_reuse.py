import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/save_evidence.py').exists(), 'controller not in plugin archive')
class SaveSyncReuseTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
        import save_evidence
        self.s = save_evidence

    def test_candidate_only_in_last_batch(self):
        rows = [{'id': pk, 'inventory': {'platform': 'aruba-aos-cx' if pk in (2, 5)
                                        else 'arubaos-switch'}} for pk in range(1, 7)]
        self.assertEqual(self.s.reuse_candidate(rows[:3], 4), 2)
        self.assertEqual(self.s.reuse_candidate(rows, 4), 5)
        self.assertEqual(self.s.reuse_candidate(rows[:4]+rows[5:], 4), 6)
        self.assertIsNone(self.s.reuse_candidate(rows[:1], 4))
        self.assertIsNone(self.s.reuse_candidate(rows, 1))

    def test_reuse_requires_dispatch_after_all_other_completed(self):
        from copy import deepcopy
        captures = {1: ({'evidence_profile': 'minimal-save'}, None),
                    2: ({'evidence_profile': 'reduced', '_post_save_started_ns': 30}, {})}
        intervals = {1: (10, 25), 2: (12, 40)}
        self.assertEqual(self.s.reusable_save(2, [1, 2], captures, intervals), 2)
        self.assertIsNone(self.s.reusable_save(2, [1, 2], captures, {1: (10, 31), 2: (12, 40)}))
        self.assertIsNone(self.s.reusable_save(2, [1, 2], captures, {2: (12, 40)}))
        self.assertIsNone(self.s.reusable_save(2, [1, 2], {2: captures[2]}, intervals))
        for bad in (None, True, 11, 41, '30'):
            copy = deepcopy(captures)
            copy[2][0]['_post_save_started_ns'] = bad
            self.assertIsNone(self.s.reusable_save(2, [1, 2], copy, intervals))
        for bad in (({'_post_save_started_ns': 30}, None),
                    ({'_post_save_started_ns': 30, 'evidence_profile': 'minimal-save'}, {})):
            self.assertIsNone(self.s.reusable_save(2, [1, 2], {1: captures[1], 2: bad}, intervals))
