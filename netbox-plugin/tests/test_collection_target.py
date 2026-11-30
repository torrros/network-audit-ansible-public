import importlib.util
from pathlib import Path
import sys
import unittest

root = Path(__file__).resolve().parents[2]
path = root / 'netbox_l2_sync/collect_worker.py'


@unittest.skipUnless(path.is_file(), 'controller source is not in plugin-only archive')
class CollectionTargetTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(path.parent))
        try:
            spec = importlib.util.spec_from_file_location('collect_worker_test', path)
            self.worker = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.worker)
        finally:
            sys.path.remove(str(path.parent))
        self.job = {'device_id': 12, 'name': 'Switch-1'}
        self.inv = {'aruba_2530': {'hosts': ['Switch-1', 'Switch-2']},
                    '_meta': {'hostvars': {'Switch-1': {'netbox_device_id': 12},
                                            'Switch-2': {'netbox_device_id': 13}}}}

    def test_single_host(self):
        result = self.worker.target_inventory(self.job, self.inv)
        self.assertEqual(list(result['all']['children']['aruba_2530']['hosts']), ['Switch-1'])

    def test_reject_other_id(self):
        with self.assertRaises(ValueError):
            self.worker.target_inventory(dict(self.job, device_id=13), self.inv)

    def test_reject_patterns_and_groups(self):
        for name in ('*', 'all', 'aruba_2530', 'Switch-1:Switch-2', '../x'):
            with self.assertRaises(ValueError):
                self.worker.target_inventory(dict(self.job, name=name), self.inv)

    def test_duplicate_ip(self):
        for info in self.inv['_meta']['hostvars'].values():
            info['ansible_host'] = '192.0.2.1'
        with self.assertRaises(ValueError):
            self.worker.target_inventory(self.job, self.inv)

    def test_cx_group_isolated_from_legacy_execution(self):
        self.inv['aruba_6000'] = {'hosts': ['CX']}
        self.inv['_meta']['hostvars']['CX'] = {'netbox_device_id': 99, 'ansible_host': '192.0.2.2'}
        job = {'device_id': 99, 'name': 'CX'}
        with self.assertRaises(ValueError):
            self.worker.target_inventory(job, self.inv)
        selected = self.worker.target_inventory(job, self.inv, group='aruba_6000')
        self.assertEqual(list(selected['all']['children']['aruba_6000']['hosts']), ['CX'])
        self.inv['_meta']['hostvars']['Switch-1']['ansible_host'] = '192.0.2.2'
        with self.assertRaises(ValueError):
            self.worker.target_inventory(job, self.inv, group='aruba_6000')

    def test_slot_failure_does_not_stop_queue(self):
        from threading import Event
        from unittest.mock import patch
        api = unittest.mock.Mock()
        jobs = [{'id': 1, 'claim_token': 'a'}, {'id': 2, 'claim_token': 'b'}]
        stop = Event()
        def request(path, method, data):
            if path.endswith('claim/'):
                return {'job': jobs.pop(0)}
            if path.endswith('2/finish/'):
                stop.set()
            return {}
        api.req.side_effect = request
        with patch.object(self.worker, 'collect', side_effect=[{'result': 'collection-error'}, {'result': 'ok'}]):
            self.assertEqual(self.worker.run_slot(api, 'ansible-playbook', stop, interval=2), 0)
        self.assertEqual(api.req.call_count, 4)
        self.assertEqual(api.req.call_args_list[1].args[2]['result'], 'collection-error')
        self.assertEqual(api.req.call_args_list[3].args[2]['result'], 'ok')
