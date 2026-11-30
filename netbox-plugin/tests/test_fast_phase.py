import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'ansible/action_plugins/nb_phase_read.py').exists(),
                     'controller not in plugin archive')
class FastPhaseTests(unittest.TestCase):
    def load(self, relative):
        spec = importlib.util.spec_from_file_location(Path(relative).stem, ROOT/relative)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_read_only_exact_commands(self):
        mod = self.load('ansible/action_plugins/nb_phase_read.py')
        conn = Mock()
        for platform, allowed in mod.READS.items():
            commands = sorted(allowed)
            conn.run_commands.return_value = ['' if c == 'no page' else 'fixture' for c in commands]
            self.assertEqual(mod.read(conn, platform, commands), conn.run_commands.return_value)
            conn.run_commands.assert_called_with(
                commands=[{'command': c} for c in commands], check_rc=True)
            for bad in (['write memory'], ['configure terminal'], ['no vlan 900'],
                        ['show running-config; write memory'], ['show running-config\nwrite memory'],
                        ['show lldp info remote-device 26'], ['no page', 'no page'], [], 'show system'):
                conn.reset_mock()
                with self.assertRaises(ValueError):
                    mod.read(conn, platform, bad)
                conn.run_commands.assert_not_called()

    def test_read_rejects_bad_response(self):
        mod = self.load('ansible/action_plugins/nb_phase_read.py')
        conn = Mock()
        for response in ([], [''], [None], ['one', 'two'], 'text'):
            conn.run_commands.return_value = response
            with self.assertRaises(ValueError):
                mod.read(conn, 'aruba_aoscx', ['show running-config'])

    def test_store_private_and_no_overwrite(self):
        mod = self.load('ansible/action_plugins/nb_phase_store.py')
        content = {'platform': 'aruba_aoscx', 'commands': {'show running-config': 'fixture'}}
        with tempfile.TemporaryDirectory() as tmp:
            mod.store(json.dumps(content), tmp)
            path = Path(tmp)/'probe.json'
            self.assertEqual(json.loads(path.read_text()), content)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(OSError):
                mod.store(content, tmp)
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            with self.assertRaises(OSError):
                mod.store(content, tmp)
            self.assertFalse((Path(tmp)/'probe.json').exists())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'probe.json'
            path.symlink_to(Path(tmp)/'target')
            with self.assertRaises(OSError):
                mod.store(content, tmp)
            self.assertFalse((Path(tmp)/'target').exists())

    def test_same_vendor_config_tasks_and_single_save(self):
        import yaml
        def tasks(filename):
            def flatten(items):
                for item in items:
                    if 'block' in item:
                        yield from flatten(item['block'])
                    else:
                        yield item
            return {t['name']: t for t in flatten(yaml.safe_load(
                (ROOT/'ansible/playbooks'/filename).read_text())[0]['tasks'])}
        for old, fast, config, vendor in (
            ('04_execute_vlan.yml', '04_execute_vlan_fast.yml',
             'Simulate or apply exact approved commands', 'arubanetworks.aos_switch.arubaoss_command'),
            ('04_execute_vlan_aoscx.yml', '04_execute_vlan_aoscx_fast.yml',
             'Process one approved configuration context at a time', 'arubanetworks.aoscx.aoscx_command'),
        ):
            original, optimized = tasks(old), tasks(fast)
            self.assertEqual(original[config], optimized[config])
            writes = [t for t in optimized.values() if vendor in t]
            self.assertEqual(len(writes), 1)
            self.assertEqual(writes[0][vendor]['commands'], ['write memory'])
            self.assertEqual(writes[0]['when'], "phase == 'save_probe'")
            for name, task in optimized.items():
                if name in original and 'ansible.builtin.assert' in task and name not in (
                    'Require one host and explicit controller parameters',):
                    self.assertEqual(task, original[name])
                if 'nb_phase_read' in task or 'nb_phase_store' in task:
                    self.assertTrue(task['no_log'])

    def test_environment_is_subprocess_local(self):
        mod = self.load('netbox_l2_sync/fast_phase.py')
        env = {'OTHER': 'keep', 'ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT': '0.05'}
        result = mod.action_environment(env, ROOT, '/tmp/private')
        self.assertEqual(result['NETBOX_L2_PHASE_CAPTURE_DIR'], '/tmp/private')
        self.assertEqual(result['ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT'], '0.1')
        self.assertEqual(result['OTHER'], 'keep')
        self.assertNotIn('NETBOX_L2_PHASE_CAPTURE_DIR', env)
        self.assertEqual(env['ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT'], '0.05')
