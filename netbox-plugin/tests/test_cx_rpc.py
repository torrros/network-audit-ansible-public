import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless((ROOT/'netbox_l2_sync/cx_rpc.py').exists(), 'controller not in plugin archive')
class CxRpcTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        import cx_rpc
        self.select = cx_rpc
        spec = importlib.util.spec_from_file_location('nb_cx_write', ROOT/'ansible/action_plugins/nb_cx_write.py')
        self.action = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.action)
        self.forward = [['vlan 900', 'name test', 'exit'], ['interface 1/1/22', 'vlan access 900', 'exit']]
        self.reverse = [['interface 1/1/22', 'vlan access 121', 'exit'], ['no vlan 900']]

    def test_selection_and_action_grammar(self):
        for blocks in (self.forward, self.reverse):
            self.assertTrue(self.select.supported_blocks(blocks))
            self.action.validate_blocks(blocks)
        for blocks in ([], [['write memory']], [['vlan 4095', 'name test', 'exit']],
                       [['vlan 900', 'name bad\nwrite memory', 'exit']],
                       [['interface 1/1/29', 'vlan access 900', 'exit']],
                       [['interface 1/1/22', 'vlan trunk allowed all', 'exit']],
                       [['interface 1/1/22', 'vlan access 0', 'exit']],
                       [['no vlan 900; write memory']], [['vlan 900', 'name test', 'end']]):
            self.assertFalse(self.select.supported_blocks(blocks))
            with self.assertRaises(ValueError):
                self.action.validate_blocks(blocks)

    def test_opt_in_live_only(self):
        with patch.dict(os.environ, {'NETBOX_L2_CX_RPC_APPLY': '1', 'NETBOX_L2_CX_RPC_SAVE': '0'}):
            self.assertTrue(self.select.rpc_enabled('apply_probe', self.forward, live=True, fast_reads=True))
            for phase, live, fast in [('probe_check', True, True), ('apply_probe', False, True),
                                      ('apply_probe', True, False), ('save_probe', True, True)]:
                self.assertFalse(self.select.rpc_enabled(phase, self.forward, live=live, fast_reads=fast))

    def test_exact_separate_contexts(self):
        for blocks in (self.forward, self.reverse):
            conn = Mock()
            conn.run_commands.side_effect = lambda **kw: ['']*len(kw['commands'])
            self.assertEqual(self.action.apply_blocks(conn, blocks), sum(blocks, []))
            self.assertEqual([c.kwargs for c in conn.run_commands.call_args_list],
                             [{'commands': [{'command': c} for c in ['configure terminal', *b, 'end']],
                               'check_rc': True} for b in blocks])

    def test_fail_before_or_stop_after_first_uncertain_write(self):
        conn = Mock()
        with self.assertRaises(ValueError):
            self.action.apply_blocks(conn, self.forward+[['write memory']])
        conn.run_commands.assert_not_called()
        conn.run_commands.return_value = ['Invalid input', '', '', '', '']
        with self.assertRaises(ValueError):
            self.action.apply_blocks(conn, self.forward)
        conn.run_commands.assert_called_once()

    def test_save_rpc_fixed_command(self):
        conn = Mock()
        conn.run_commands.return_value = ['']
        self.action.checked_rpc(conn, ['write memory'])
        conn.run_commands.assert_called_once_with(commands=[{'command': 'write memory'}], check_rc=True)

    def test_rpc_playbook_preserves_guards_and_stamp_task(self):
        import yaml
        def tasks(filename):
            return {t['name']: t for t in yaml.safe_load(
                (ROOT/'ansible/playbooks'/filename).read_text())[0]['tasks'][0]['block']}
        old = tasks('04_execute_vlan_aoscx_fast.yml')
        new = tasks('04_execute_vlan_aoscx_rpc.yml')
        for name in ('Guard operation against current RAW', 'Read live CX evidence',
                     'Require complete capture', 'Require check and save to preserve exact running RAW',
                     'Store private probe on controller'):
            self.assertEqual(old[name], new[name])
        self.assertEqual(new['Profile write memory only']['nb_cx_write']['phase'], 'save_probe')
        self.assertTrue(new['Profile write memory only']['no_log'])
        self.assertTrue(new['Apply approved CX contexts through persistent CLI']['no_log'])
