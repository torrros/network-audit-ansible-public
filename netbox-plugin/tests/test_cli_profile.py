import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT/'ansible/action_plugins/nb_cli_profile.py'


@unittest.skipUnless(MODULE.exists(), 'controller not in plugin archive')
class CLIProfileTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('nb_cli_profile', MODULE)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def connection(self, platform, *, drift=False, dirty=False):
        connection = Mock()
        calls = []
        def run(commands, check_rc):
            self.assertTrue(check_rc)
            command = commands[0]['command']
            calls.append(command)
            if command == 'no page':
                return ['']
            if command == 'show running-config':
                return [self.mod.HEADERS[platform] + (' changed' if drift and calls.count(command) > 1 else ' fixture')]
            if command == self.mod.COMMANDS[platform][2]:
                return ['dirty' if dirty else sorted(self.mod.CLEAN[platform])[0]]
            return ['fixture']
        connection.run_commands.side_effect = run
        return connection, calls

    def test_both_profiles_fixed_commands_and_no_raw_output(self):
        for platform in self.mod.COMMANDS:
            conn, calls = self.connection(platform)
            result = self.mod.sample(conn, platform)
            self.assertEqual(calls, list(self.mod.COMMANDS[platform])*2)
            self.assertTrue(all(c == 'no page' or c.startswith('show ') or
                                c == 'checkpoint diff startup-config running-config' for c in calls))
            self.assertEqual(set(result), {'rounds', 'raw_sha256', 'startup_clean'})
            for row in result['rounds'][0]:
                self.assertEqual(set(row), {'seconds', 'command', 'bytes'})

    def test_dirty_startup_or_raw_drift_rejected(self):
        for platform in self.mod.COMMANDS:
            for kwargs in ({'drift': True}, {'dirty': True}):
                conn, _ = self.connection(platform, **kwargs)
                with self.assertRaises(ValueError):
                    self.mod.sample(conn, platform)


    def test_action_uses_persistent_socket_not_module_transfer(self):
        from unittest.mock import patch
        action = self.mod.ActionModule.__new__(self.mod.ActionModule)
        action._task = Mock(args={'platform': 'aruba_aoscx'})
        action._connection = Mock(socket_path='/tmp/fixture')
        conn, _ = self.connection('aruba_aoscx')
        with patch.object(self.mod.ActionBase, 'run', return_value={}), \
             patch.object(self.mod, 'Connection', return_value=conn) as rpc, \
             patch.object(self.mod, 'store_report') as store:
            result = action.run(task_vars={})
            rpc.assert_called_once_with('/tmp/fixture')
            self.assertFalse(result['changed'])
            self.assertEqual(len(store.call_args.args[0]['rounds']), 2)
            self.assertNotIn('rounds', result)
            action._connection.socket_path = None
            self.assertEqual(action.run()['profile_error'], 'socket-unavailable')
            action._task.args['command'] = 'write memory'
            self.assertEqual(action.run()['profile_error'], 'invalid-platform')


    def test_store_private_report_and_refuse_overwrite(self):
        import json
        import os
        import stat
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'NETBOX_L2_CLI_PROFILE_DIR': tmp}):
            report = {'rounds': [], 'raw_sha256': 'fixture', 'startup_clean': True}
            self.mod.store_report(report)
            path = Path(tmp)/'profile.json'
            self.assertEqual(json.loads(path.read_text()), report)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(OSError):
                self.mod.store_report({'error': 'fixture'})
            self.assertEqual(json.loads(path.read_text()), report)

    def test_store_rejects_nonprivate_directory(self):
        import os
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'NETBOX_L2_CLI_PROFILE_DIR': tmp}):
            os.chmod(tmp, 0o755)
            with self.assertRaises(OSError):
                self.mod.store_report({'error': 'fixture'})
            self.assertFalse((Path(tmp)/'profile.json').exists())


    def test_full_capture_exact_schema_and_fixed_read_only_commands(self):
        for platform in self.mod.COMMANDS:
            commands = self.mod.COMMANDS[platform]
            def run(commands, check_rc):
                self.assertTrue(check_rc)
                result = []
                for item in commands:
                    command = item['command']
                    self.assertIn(command, self.mod.COMMANDS[platform])
                    if command == 'no page':
                        result.append('')
                    elif command == 'show running-config':
                        result.append(self.mod.HEADERS[platform])
                    elif command == self.mod.COMMANDS[platform][2]:
                        result.append(sorted(self.mod.CLEAN[platform])[0])
                    else:
                        result.append('AOS-CX LLDP Neighbor Information fixture')
                return result
            conn = Mock()
            conn.run_commands.side_effect = run
            source = self.mod.capture_evidence(conn, platform,
                        {'name': 'fixture', 'ip': '192.0.2.1', 'model': 'fixture'})
            self.assertEqual(source['platform'], platform)
            expected = set(commands)
            if platform == 'aruba_aoss':
                expected.remove('no page')
                expected.add('details')
                self.assertEqual(source['commands']['details'], {})
                self.assertFalse(source['check_mode_ok'])
            else:
                self.assertTrue(source['scan_complete'])
                self.assertEqual(source['evidence_profile'], 'full')
            self.assertEqual(set(source['commands']), expected)
            conn.run_commands.assert_called_once()

    def test_full_capture_rejects_truncated_command_list(self):
        conn = Mock()
        conn.run_commands.return_value = ['fixture']
        with self.assertRaises(self.mod.ProfileError):
            self.mod.capture_evidence(conn, 'aruba_aoscx',
                        {'name': 'fixture', 'ip': '192.0.2.1', 'model': 'fixture'})


    def test_reduced_capture_allows_dirty_only_when_explicit(self):
        for platform in self.mod.COMMANDS:
            conn = Mock()
            commands = self.mod.COMMANDS[platform]
            def run(commands, check_rc):
                values = {'no page': '', 'show running-config': self.mod.HEADERS[platform],
                          self.mod.COMMANDS[platform][2]: 'dirty',
                          'show version': 'AOS-CX'}
                return [values.get(item['command'], 'fixture') for item in commands]
            conn.run_commands.side_effect = run
            identity = {'name': 'fixture', 'ip': '192.0.2.1', 'model': 'fixture'}
            with self.assertRaises(self.mod.ProfileError):
                self.mod.capture_evidence(conn, platform, identity, full=False)
            source = self.mod.capture_evidence(conn, platform, identity, full=False, allow_dirty=True)
            output = source['commands']
            self.assertEqual(output[commands[2]], 'dirty')
            self.assertFalse(any('lldp' in key or 'capacities' in key for key in output))
            if platform == 'aruba_aoscx':
                self.assertFalse(source['scan_complete'])
                self.assertEqual(source['evidence_profile'], 'reduced')
                self.assertEqual(len(output), 8)
            else:
                self.assertEqual(set(output), {'show running-config', 'show config status',
                                                'show system', 'details'})
