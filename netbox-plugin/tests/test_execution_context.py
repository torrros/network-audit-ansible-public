import importlib.util
import os
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/execution_context.py').exists(),
                     'controller not in plugin archive')
class ExecutionContextTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        import execution_context as ec
        self.ec = ec

    def test_inventory_once_and_independent_copy(self):
        loader = Mock(return_value={'hosts': ['fixture']})
        with self.ec.execution_scope(cache=True, sessions=False):
            self.ec.load_inventory(loader)['hosts'].append('changed')
            self.assertEqual(self.ec.load_inventory(loader), {'hosts': ['fixture']})
            loader.assert_called_once()
            self.ec.disable_reuse()
            self.ec.load_inventory(loader)
            self.assertEqual(loader.call_count, 2)
        self.ec.load_inventory(loader)
        self.assertEqual(loader.call_count, 3)

    def test_context_does_not_leak_and_copies_to_parallel_reads(self):
        import execution_worker
        loader = Mock(return_value={'fixture': 1})
        with self.ec.execution_scope(cache=True, sessions=False):
            pending = execution_worker.parallel_read([{'id': 1}, {'id': 2}],
                                                   lambda row: self.ec.load_inventory(loader))
            self.assertEqual([v.result() for v in pending.values()], [{'fixture': 1}]*2)
            loader.assert_called_once()
        self.assertIsNone(self.ec.CURRENT.get())

    def test_separate_device_and_run_namespaces(self):
        ec = self.ec
        with patch('ansible.release.__version__', ec.CORE_VERSION), \
             patch.object(ec.shutil, 'which', return_value='/usr/bin/ansible-connection'):
            with ec.execution_scope(cache=True, sessions=True):
                a = ec.phase_environment({}, ROOT, {'id': 1}, {'host': 'a'}, eligible=True)
                b = ec.phase_environment({}, ROOT, {'id': 2}, {'host': 'b'}, eligible=True)
                self.assertNotEqual(a['NETBOX_L2_SESSION_DIRECTORY'], b['NETBOX_L2_SESSION_DIRECTORY'])
                self.assertEqual(a, ec.phase_environment({}, ROOT, {'id': 1}, {'host': 'a'}, eligible=True))
                with self.assertRaises(ValueError):
                    ec.phase_environment({}, ROOT, {'id': 1}, {'host': 'changed'}, eligible=True)
                self.assertEqual(ec.phase_environment({}, ROOT, {'id': 1}, {}, eligible=False), {})
            self.assertFalse(Path(a['NETBOX_L2_SESSION_DIRECTORY']).exists())
            with ec.execution_scope(cache=True, sessions=True):
                c = ec.phase_environment({}, ROOT, {'id': 1}, {'host': 'a'}, eligible=True)
                self.assertNotEqual(a['NETBOX_L2_SESSION_DIRECTORY'], c['NETBOX_L2_SESSION_DIRECTORY'])

    def test_same_socket_observation_and_failure_disables_reuse(self):
        ec = self.ec
        with patch('ansible.release.__version__', ec.CORE_VERSION), \
             patch.object(ec.shutil, 'which', return_value='/usr/bin/ansible-connection'):
            with ec.execution_scope(cache=True, sessions=True) as ctx:
                env = ec.phase_environment({}, ROOT, {'id': 1}, {'host': 'a'}, eligible=True)
                path = Path(env['NETBOX_L2_SESSION_DIRECTORY'])/'sock'
                with socket.socket(socket.AF_UNIX) as sock:
                    import json
                    def observe(*args, **kwargs):
                        info = path.stat()
                        Path(kwargs['env']['NETBOX_L2_SOCKET_TRACE_FILE']).write_text(
                            json.dumps([path.name, info.st_dev, info.st_ino])+'\n')
                    def first(*args, **kwargs):
                        sock.bind(str(path))
                        observe(*args, **kwargs)
                    ec.run_scoped(first, [], timeout=1, env=env)
                    with socket.socket(socket.AF_UNIX) as extra:
                        extra.bind(str(path.parent/'extra'))
                        ec.run_scoped(observe, [], timeout=1, env=env)
                    self.assertEqual(ctx.observations, [False, True])
                    ec.run_scoped(Mock(), [], timeout=1, env=env)
                    self.assertEqual(ctx.observations, [False, True, False])
                path.unlink()
                with self.assertRaises(RuntimeError):
                    ec.run_scoped(Mock(side_effect=RuntimeError()), [], timeout=1, env=env)
                self.assertTrue(ctx.disabled)

    def test_default_off_and_explicit_core_version_gate(self):
        ec = self.ec
        with patch.dict(os.environ, {'NETBOX_L2_CACHE_INVENTORY': '0', 'NETBOX_L2_REUSE_SSH': '0'}):
            with ec.execution_scope() as ctx:
                self.assertIsNone(ctx)
        with patch('ansible.release.__version__', '99.0'):
            with ec.execution_scope(cache=True, sessions=True):
                with self.assertRaises(ValueError):
                    ec.phase_environment({}, ROOT, {'id': 1}, {}, eligible=True)
