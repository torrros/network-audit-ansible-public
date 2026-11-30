"""Save proof is deliberately distinct from inventory/Actual Config evidence."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/save_evidence.py').exists(), 'controller not in plugin archive')
class MinimalSaveTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
        import save_evidence
        self.s = save_evidence

    def test_adaptive_selection(self):
        for parallel in (False, True):
            self.assertFalse(self.s.use_minimal_save(1, [1], parallel))
        self.assertTrue(self.s.use_minimal_save(1, [1, 2], False))
        self.assertFalse(self.s.use_minimal_save(2, [1, 2], False))
        self.assertTrue(self.s.use_minimal_save(2, [1, 2], True))
        self.assertTrue(self.s.use_minimal_save(1, [1, 2], True))
        with self.assertRaises(ValueError):
            self.s.use_minimal_save(3, [1, 2], False)

    def test_minimal_proof_both_platforms(self):
        from planner.execution import Blocked
        from planner.precheck import raw_hash
        from copy import deepcopy
        for platform, status in (
                ('aruba_aoss', 'The running configuration matches the saved configuration.'),
                ('aruba_aoscx', 'No difference in configs.')):
            raw = self.s.RAW_HEADER[platform] + '\nfixture'
            key = self.s.STATUS_COMMAND[platform]
            source = dict(platform=platform, evidence_profile='minimal-save',
                          scan_complete=False, commands={'no page': '',
                              'show running-config': raw, key: status})
            self.assertEqual(self.s.validate_minimal_save(source, platform, raw_hash(raw)), (source, None))
            for field, value in ((key, 'dirty'), ('show running-config', raw+'changed')):
                bad = deepcopy(source)
                bad['commands'][field] = value
                with self.assertRaises(Blocked):
                    self.s.validate_minimal_save(bad, platform, raw_hash(raw))
            bad = deepcopy(source)
            bad['commands'].pop(key)
            with self.assertRaises(Blocked):
                self.s.validate_minimal_save(bad, platform, raw_hash(raw))

    def test_minimal_proof_cannot_be_uploaded_or_used_before_save(self):
        import execution_worker as worker
        from planner.execution import Blocked
        api = Mock()
        with self.assertRaises(Blocked):
            worker.upload(api, {}, ({'evidence_profile': 'minimal-save'}, None))
        api.req.assert_not_called()
        with self.assertRaises(Blocked):
            worker.invoke(api, None, {}, 'probe', full_evidence=False, minimal_save=True)

    def test_cx_minimal_playbook_commands(self):
        import yaml
        from jinja2.nativetypes import NativeEnvironment
        play = yaml.safe_load((ROOT/'ansible/playbooks/04_execute_vlan_aoscx.yml').read_text())[0]
        v = play['vars']
        env = NativeEnvironment()
        env.filters['bool'] = bool
        template = env.from_string(v['read_commands'])
        for full, minimal in ((False, True), (False, False), (True, False)):
            got = template.render(full_evidence=full, minimal_save=minimal, **{
                k: v[k] for k in ('minimal_read_commands', 'base_read_commands', 'full_only_commands')})
            expected = list(self.s.minimal_commands('aruba_aoscx')) if minimal else (
                v['base_read_commands'] + (v['full_only_commands'] if full else []))
            self.assertEqual(got, expected)

    def test_aoss_minimal_proof_skips_parser_evidence(self):
        import yaml
        play = yaml.safe_load((ROOT/'ansible/playbooks/04_execute_vlan.yml').read_text())[0]
        tasks = {task['name']: task for task in play['tasks']}
        for name in ('Read live VLAN and interface evidence', 'Require complete live evidence',
                     'Store private probe on controller'):
            self.assertIn('not (minimal_save | default(false) | bool)', tasks[name]['when'])
        minimal = tasks['Store private minimal save proof']
        self.assertIn("'evidence_profile': 'minimal-save'", minimal['ansible.builtin.copy']['content'])
        self.assertTrue(minimal['no_log'])
