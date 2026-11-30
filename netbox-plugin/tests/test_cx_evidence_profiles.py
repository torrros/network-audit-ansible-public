"""Controller evidence profiles; plugin-only distribution skips these tests."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/cx_probe.py').exists(), 'controller not in plugin archive')
class CXEvidenceProfiles(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
        import cx_probe
        import execution_worker
        self.cx, self.worker = cx_probe, execution_worker

    def test_profiles_match_both_playbooks(self):
        import yaml
        for name in ('04_probe_vlan_aoscx.yml', '04_execute_vlan_aoscx.yml'):
            v = yaml.safe_load((ROOT/'ansible/playbooks'/name).read_text())[0]['vars']
            self.assertEqual(tuple(v['base_read_commands']), self.cx.evidence_commands(False))
            self.assertEqual(tuple(v['base_read_commands']+v['full_only_commands']), self.cx.evidence_commands(True))
        self.assertEqual(len(self.cx.evidence_commands(False)), 8)
        self.assertEqual(len(self.cx.evidence_commands(True)), 11)
        self.assertIn('checkpoint diff startup-config running-config', self.cx.evidence_commands(False))

    def test_missing_or_wrong_evidence_fails_closed(self):
        from planner.execution import Blocked
        for full in (True, False):
            source = {'evidence_profile': 'full' if full else 'reduced',
                      'scan_complete': full,
                      'commands': {key: 'fixture' for key in self.cx.evidence_commands(full)}}
            self.cx.validate_evidence(source, full)
            with self.assertRaises(Blocked):
                self.cx.validate_evidence(source, not full)
            source['commands'].pop('show running-config')
            with self.assertRaises(Blocked):
                self.cx.validate_evidence(source, full)

    def test_reduced_preflight_refused_before_io(self):
        with patch.object(self.cx, 'run_process') as run:
            with self.assertRaises(ValueError):
                self.cx.probe(None, None, {}, phase='probe_check', full_evidence=False)
        run.assert_not_called()

    def test_worker_forwards_profile_to_cx(self):
        row = {'inventory': {'platform': 'aruba-aos-cx', 'name': 'CX'}}
        with patch.object(self.cx, 'probe', return_value=('source', 'doc')) as probe:
            self.assertEqual(self.worker.invoke(None, None, row, 'probe', full_evidence=False), ('source', 'doc'))
            self.assertFalse(probe.call_args.kwargs['full_evidence'])
            self.worker.invoke(None, None, row, 'probe')
            self.assertTrue(probe.call_args.kwargs['full_evidence'])


    def test_libssh_write_rejected_before_any_io(self):
        with patch.object(self.cx, 'run_process') as run:
            for phase in ('apply_probe', 'save_probe'):
                with self.assertRaises(ValueError):
                    self.cx.probe(None, None, {}, phase=phase, live=True, ssh_type='libssh')
            with self.assertRaises(ValueError):
                self.cx.probe(None, None, {}, ssh_type='unknown')
        run.assert_not_called()

    def test_save_bundles_read_but_keeps_pre_and_post_hash_guards(self):
        import yaml
        play = yaml.safe_load((ROOT/'ansible/playbooks/04_execute_vlan_aoscx.yml').read_text())[0]
        block = play['tasks'][0]['block']
        names = [task['name'] for task in block]
        save = block[names.index('Save only the separately verified running configuration')]
        self.assertEqual(save['when'], "phase == 'save_probe' and not (profile_save | default(false) | bool)")
        self.assertEqual(save['arubanetworks.aoscx.aoscx_command']['commands'],
                         "{{ ['write memory'] + read_commands }}")
        self.assertLess(names.index('Guard operation against current RAW'),
                        names.index(save['name']))
        self.assertLess(names.index(save['name']),
                        names.index('Require check and save to preserve exact running RAW'))
        read = block[names.index('Read live CX evidence')]
        self.assertEqual(read['when'], "phase != 'save_probe' or (profile_save | default(false) | bool)")
        verify = block[names.index('Require check and save to preserve exact running RAW')]
        checks = verify['ansible.builtin.assert']['that']
        self.assertIn("(cli_stdout[1] | hash('sha256')) == expected_hash", checks)
        self.assertIn("(cli_stdout[2 if (minimal_save | default(false) | bool) else 7] | trim) == 'No difference in configs.'", checks)


    def test_shared_socket_experiment_rejects_writes_and_other_phases(self):
        with patch.object(self.cx, 'run_process') as run:
            for phase in ('probe_check', 'apply_probe', 'save_probe'):
                with self.assertRaises(ValueError):
                    self.cx.probe(None, None, {}, phase=phase, diagnostic_socket_dir='/tmp')
            with self.assertRaises(ValueError):
                self.cx.probe(None, None, {}, diagnostic_socket_dir='/tmp', live=True)
        run.assert_not_called()

    def test_socket_fingerprint_does_not_include_regular_files(self):
        import socket
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory/'regular').write_text('fixture')
            self.assertEqual(self.cx.socket_fingerprint(directory), set())
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.bind(str(directory/'control'))
                first = self.cx.socket_fingerprint(directory)
                self.assertEqual(len(first), 1)
                self.assertEqual(first, self.cx.socket_fingerprint(directory))


    def test_cx_save_guard_omits_unused_pre_save_startup_diff(self):
        import yaml
        from jinja2.nativetypes import NativeEnvironment
        play = yaml.safe_load((ROOT/'ansible/playbooks/04_execute_vlan_aoscx.yml').read_text())[0]
        env = NativeEnvironment()
        env.filters['bool'] = bool
        commands = env.from_string(play['vars']['guard_commands'])
        raw = ['no page', 'show running-config']
        self.assertEqual(commands.render(phase='save_probe'), raw)
        for phase in ('probe_check', 'apply_probe'):
            self.assertEqual(commands.render(phase=phase), raw+['checkpoint diff startup-config running-config'])
        tasks = {t['name']: t for t in play['tasks'][0]['block']}
        self.assertEqual(tasks['Profile write memory only']['arubanetworks.aoscx.aoscx_command']['commands'], ['write memory'])
        self.assertEqual(tasks['Profile write memory only']['when'], "phase == 'save_probe' and (profile_save | default(false) | bool)")
        self.assertLess(list(tasks).index('Guard operation against current RAW'), list(tasks).index('Profile write memory only'))
        self.assertIn('checkpoint diff startup-config running-config', play['vars']['base_read_commands'])
