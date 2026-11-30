import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/cx_timing.py').exists(), 'controller not in plugin archive')
class CXTimingTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        import cx_timing
        self.timing = cx_timing

    def test_callback_environment_is_local(self):
        env = {'ANSIBLE_CALLBACK_PLUGINS': '/old', 'OTHER': 'preserved'}
        result = self.timing.enable_callback(env, ROOT, '/tmp/diagnostic')
        self.assertEqual(result['ANSIBLE_CALLBACKS_ENABLED'], 'nb_phase_timing')
        self.assertEqual(result['OTHER'], 'preserved')
        self.assertEqual(env['ANSIBLE_CALLBACK_PLUGINS'], '/old')
        self.assertNotIn('NETBOX_L2_TIMING_FILE', env)

    def test_only_allowlisted_numeric_timings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'timing.json'
            valid = [{'task': 'write-memory', 'seconds': 12.5},
                     {'task': 'config-rpc', 'seconds': 2.25}]
            path.write_text(json.dumps(valid))
            self.assertEqual(self.timing.safe_rows(path), valid)
            for bad in ([{'task': 'secret data', 'seconds': 1}],
                        [{'task': 'read-evidence', 'seconds': 1, 'raw': 'secret'}],
                        [{'task': 'read-evidence', 'seconds': float('nan')}],
                        [{'task': 'read-evidence', 'seconds': True}]):
                path.write_text(json.dumps(bad))
                self.assertEqual(self.timing.safe_rows(path), [])
            path.unlink()
            self.assertEqual(self.timing.safe_rows(path), [])


    def test_save_stamp_is_optional_integer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'stamp.json'
            self.assertIsNone(self.timing.capture_started_ns(path))
            for value in (True, -1, 0, 1.5, {'stamp': 123}, '123'):
                path.write_text(json.dumps(value))
                self.assertIsNone(self.timing.capture_started_ns(path))
            path.write_text('123')
            self.assertEqual(self.timing.capture_started_ns(path), 123)
