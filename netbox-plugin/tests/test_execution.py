import sys
import unittest
from pathlib import Path
from copy import deepcopy
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.execution import vlan_table, port_table, verify_membership, outside_vlan, Blocked, validate_payload
from planner.approval import digest
from planner.execution import progress_allowed, completion_allowed, startup_clean, CLEAN_MESSAGES, verify_outside_vlan


class ExecutionTests(unittest.TestCase):
    def test_vlan_capacity_and_rows(self):
        cap, rows = vlan_table("Maximum VLANs to support : 256\nVLAN ID Name | Status Voice Jumbo\n1 DEFAULT_VLAN | Port-based No No\n29 Users | Port-based No No")
        self.assertEqual(cap, 256)
        self.assertEqual(rows[29], ('Users', 'port-based'))
        with self.assertRaises(Blocked):
            vlan_table("Maximum VLANs to support : 256\nVLAN ID Name | Status\n29 broken")
        with self.assertRaises(Blocked):
            vlan_table("invalid input")

    def test_port_state(self):
        text = "Status and Counters - Port Status\nPort Type | Alert Enabled Status Mode\n23 100/1000T | No Yes Up 1000FDx\n24 | No Yes Down Auto\n25 SFP | No No Down Auto"
        self.assertEqual(port_table(text), {'23': (True, True), '24': (True, False), '25': (False, False)})
        with self.assertRaises(Blocked):
            port_table(text + "\n26 | error")

    def test_commands_bound_to_digest_and_operations(self):
        change = {'action': 'create_vlan', 'after': {'vid': 30, 'name': 'Test'}}
        row = {'id': 1, 'changes': [change], 'commands': ['vlan 30', 'name "Test"', 'exit'],
               'rollback_commands': ['no vlan 30']}
        payload = {'record_version': 1, 'plan': {'status': 'preview', 'vlan': 30, 'vlan_name': 'Test', 'devices': [row]}}
        validate_payload(payload, digest(payload))
        row['commands'].append('write memory')
        with self.assertRaises(Blocked):
            validate_payload(payload, digest(payload))

    def test_verify_full_membership_and_unrelated_settings(self):
        def vlan(name, tags, untagged):
            return dict(name=name, tagged_ports=tags, untagged_ports=untagged, ip_address=None, ip_assignment='none', helper_addresses=[])
        before = {'vlans': {'29': vlan('Users', [], [1])},
                  'interfaces': {'1': {'untagged_vlan': 29, 'tagged_vlans': []}},
                  'parse_stats': {'unsupported_statements': 0}, 'management': {'ssh': True}}
        row = {'changes': [{'action': 'create_vlan', 'after': {'vid': 30, 'name': 'Test'}},
                           {'action': 'move_untagged', 'port': '1',
                            'before': {'untagged': 29, 'tagged': []}, 'after': {'untagged': 30, 'tagged': []}}]}
        after = deepcopy(before)
        after['vlans']['30'] = vlan('Test', [], [1])
        after['vlans']['29']['untagged_ports'] = []
        after['interfaces']['1']['untagged_vlan'] = 30
        before['spanning_tree'] = {'enabled': None, 'disabled_vlans': [29]}
        after['spanning_tree'] = {'enabled': None, 'disabled_vlans': [29, 30]}
        self.assertTrue(verify_membership(before, after, row, 30))
        self.assertEqual(after['spanning_tree']['disabled_vlans'], [29, 30])
        after['spanning_tree']['enabled'] = True
        with self.assertRaises(Blocked):
            verify_membership(before, after, row, 30)
        after['spanning_tree']['enabled'] = None
        after['management']['ssh'] = False
        with self.assertRaises(Blocked):
            verify_membership(before, after, row, 30)

    def test_non_vlan_raw_changes(self):
        before = 'hostname "SW1"\nvlan 29\n name "Users"\n exit\nno telnet-server'
        after = before.replace(' exit', ' tagged 23\n exit')
        self.assertEqual(outside_vlan(before), outside_vlan(after))
        self.assertNotEqual(outside_vlan(before), outside_vlan(after.replace('no telnet-server','telnet-server')))


    def test_execution_order_and_completion(self):
        plan = {'devices': [{'id': 1, 'commands': ['vlan 30']},
                            {'id': 2, 'commands': []},
                            {'id': 3, 'commands': ['vlan 30']}]}
        events = []
        def add(code, device, stage):
            self.assertTrue(progress_allowed(plan, events, code, device, stage))
            events.append({'code': code, 'device': device, 'stage': stage})
        self.assertFalse(progress_allowed(plan, events, 'apply-start', 1, 'applying'))
        for d in (1, 2, 3):
            add('preflight-ok', d, 'preflight')
        add('neighbors-ok', None, 'preflight')
        for d in (1, 3):
            add('check-mode-ok', d, 'preflight')
        self.assertTrue(completion_allowed(plan, events, 'check'))
        self.assertFalse(completion_allowed(plan, events, 'live'))
        add('apply-start', 1, 'applying')
        add('apply-ok', 1, 'applying')
        add('verify-ok', 1, 'applying')
        self.assertFalse(progress_allowed(plan, events, 'apply-start', 3, 'applying'))
        add('verify-ok', 2, 'applying')
        add('apply-start', 3, 'applying')
        add('apply-ok', 3, 'applying')
        add('verify-ok', 3, 'applying')
        self.assertFalse(progress_allowed(plan, events, 'save-start', 1, 'saving'))
        for d in (1, 2, 3):
            add('verify-ok', d, 'verifying')
        self.assertFalse(progress_allowed(plan, events, 'save-start', 1, 'saving'))
        add('neighbors-ok', None, 'verifying')
        for d in (1, 3):
            add('save-start', d, 'saving')
            add('save-ok', d, 'saving')
        for d in (1, 2, 3):
            add('sync-ok', d, 'syncing')
        self.assertTrue(completion_allowed(plan, events, 'live'))


    def test_config_status_real_firmware(self):
        self.assertTrue(startup_clean('\nThe running configuration matches the saved configuration.\r\n'))
        self.assertTrue(startup_clean('Running configuration is the same as the startup configuration.'))
        for text in ('', 'Invalid input: status', 'The running configuration does not match the saved configuration.',
                     'The running configuration matches the saved configuration.\nError', None):
            self.assertFalse(startup_clean(text))
        # Ensure every write guard uses the same explicit allowlist.
        import yaml
        playbook = Path(__file__).resolve().parents[2] / 'ansible/playbooks/04_execute_vlan.yml'
        self.assertEqual(set(yaml.safe_load(playbook.read_text())[0]['vars']['clean_config_status']), CLEAN_MESSAGES)

    def test_observed_vlan_and_port_formats(self):
        text = """ Status and Counters - VLAN Information
  Maximum VLANs to support : 256
  Primary VLAN : DEFAULT_VLAN
  Management VLAN :

  VLAN ID Name                             | Status     Voice Jumbo
  ------- -------------------------------- + ---------- ----- -----
  1       DEFAULT_VLAN                     | Port-based No    No
  29      VLAN29                           | Port-based No    No
  220     Cam                              | Port-based No    No
"""
        cap, vlans = vlan_table(text)
        self.assertEqual(cap, 256)
        self.assertEqual(set(vlans), {1, 29, 220})
        self.assertNotIn(40, vlans)
        self.assertEqual(port_table(""" Status and Counters - Port Status
                   | Intrusion                           MDI  Flow
  Port  Type       | Alert     Enabled Status Mode       Mode Ctrl
  ----- ---------- + --------- ------- ------ ---------- ---- ----
  23    10/100TX   | No        Yes     Up     100FDx     MDI  off
  24    10/100TX   | No        Yes     Down   10FDx      MDIX off
  27               | No        Yes     Down   .               off
"""), {'23': (True, True), '24': (True, False), '27': (True, False)})


    def test_stp_disabled_list_is_not_apply_invariant(self):
        before = 'hostname "SW1"\nspanning-tree vlan 99,150\n disable'
        wrapped = 'hostname "SW1"\nspanning-tree vlan\n 99-100,150 disable'
        doc = {'parse_stats': {'unsupported_statements': 0},
               'spanning_tree': {'enabled': None, 'disabled_vlans': [99,150]}}
        actual = deepcopy(doc)
        actual['spanning_tree']['disabled_vlans'] = [99,100,150]
        verify_outside_vlan(before, wrapped, doc, actual)
        verify_outside_vlan(before, 'hostname "SW1"', doc,
                            dict(doc, spanning_tree={'enabled': None, 'disabled_vlans': []}))
        for raw in (wrapped+'\nno tftp client', wrapped+'\nspanning-tree',
                    wrapped.replace('disable', 'enable')):
            with self.assertRaisesRegex(Blocked, 'unexpected-raw-change'):
                verify_outside_vlan(before, raw, doc, actual)
        actual['spanning_tree']['enabled'] = True
        with self.assertRaisesRegex(Blocked, 'unexpected-stp-change'):
            verify_outside_vlan(before, wrapped, doc, actual)
        actual['parse_stats']['unsupported_statements'] = 2
        with self.assertRaisesRegex(Blocked, 'postparse-unsupported'):
            verify_outside_vlan(before, wrapped, doc, actual)



    def test_combined_playbook_guard_order(self):
        import yaml
        playbook = Path(__file__).resolve().parents[2] / 'ansible/playbooks/04_execute_vlan.yml'
        tasks = yaml.safe_load(playbook.read_text())[0]['tasks']
        names = [t['name'] for t in tasks]
        self.assertLess(names.index('Check exact running configuration before any write'),
                        names.index('Simulate or apply exact approved commands'))
        self.assertLess(names.index('Save only previously verified running configuration'),
                        names.index('Read post-write running configuration and save status'))
        self.assertLess(names.index('Validate post-write capture'),
                        names.index('Store private probe on controller'))
        task = tasks[names.index('Simulate or apply exact approved commands')]
        self.assertIn('probe_check', task['check_mode'])
        self.assertIn('apply_probe', task['when'])
        self.assertEqual(task['arubanetworks.aos_switch.arubaoss_config']['save_when'], 'never')


    def test_local_tagged_verification_preserves_native_and_other_tags(self):
        before = {'vlans': {'29': {'name': 'Users', 'tagged_ports': [], 'untagged_ports': [1]},
                            '40': {'name': 'Mgmt', 'tagged_ports': [1], 'untagged_ports': []},
                            '100': {'name': 'Lab', 'tagged_ports': [], 'untagged_ports': []}},
                  'interfaces': {'1': {'untagged_vlan': 29, 'tagged_vlans': [40]}},
                  'parse_stats': {'unsupported_statements': 0}}
        row = {'changes': [{'action': 'add_tagged', 'port': '1',
                           'before': {'untagged': 29, 'tagged': [40]},
                           'after': {'untagged': 29, 'tagged': [40, 100]}}]}
        after = deepcopy(before)
        after['vlans']['100']['tagged_ports'] = [1]
        after['interfaces']['1']['tagged_vlans'] = [40, 100]
        self.assertTrue(verify_membership(before, after, row, 100))
        after['vlans']['40']['tagged_ports'] = []
        after['interfaces']['1']['tagged_vlans'] = [100]
        with self.assertRaises(Blocked):
            verify_membership(before, after, row, 100)


    def test_execution_evidence_excludes_unused_collector_commands(self):
        import yaml
        from jinja2 import StrictUndefined

        playbook = Path(__file__).resolve().parents[2] / 'ansible/playbooks/04_execute_vlan.yml'
        play = yaml.safe_load(playbook.read_text())[0]
        tasks = play['tasks']
        task = next(t for t in tasks if t['name'] == 'Read live VLAN and interface evidence')
        self.assertEqual(task['arubanetworks.aos_switch.arubaoss_command']['commands'],
                         '{{ execution_all_evidence_commands }}')

        # Evaluate both profiles (and the safe default) rather than compare the
        # Jinja expression itself to the command list. No network I/O.
        from jinja2.nativetypes import NativeEnvironment
        env = NativeEnvironment(undefined=StrictUndefined)
        env.filters['bool'] = bool
        expression = env.from_string(play['vars']['execution_evidence_commands'])
        expected = ['show system', 'show vlans', 'show interfaces brief',
                    'show lldp info remote-device']
        bulk_command = 'show lldp info remote-device detail'
        self.assertEqual(expression.render(), expected + [bulk_command])
        self.assertEqual(expression.render(full_evidence=True), expected + [bulk_command])
        self.assertEqual(expression.render(full_evidence=True, bulk_lldp=False), expected)
        self.assertEqual(expression.render(full_evidence=False), ['show system'])

        import re
        env.filters['regex_replace'] = lambda value, pattern, replacement: re.sub(pattern, replacement, str(value))
        env.filters['zip'] = zip
        ports = env.from_string(play['vars']['execution_detail_ports'])
        details = env.from_string(play['vars']['execution_detail_commands'])
        combined = env.from_string(play['vars']['execution_all_evidence_commands'])
        profiles = [(True, True, []), (True, False, ['26', '28']),
                    (False, True, []), (False, False, [])]
        for full, bulk, expected_ports in profiles:
            selected = ports.render(route_ports=['26', '28'], full_evidence=full, bulk_lldp=bulk)
            self.assertEqual(selected, expected_ports)
            detail_commands = details.render(execution_detail_ports=selected)
            self.assertEqual(detail_commands, ['show lldp info remote-device ' + port for port in expected_ports])
            base = expression.render(full_evidence=full, bulk_lldp=bulk)
            commands = combined.render(execution_evidence_commands=base, execution_detail_commands=detail_commands)
            self.assertEqual(commands, base + detail_commands)
        self.assertEqual(ports.render(), [])
        self.assertNotIn('loop', task)

        capture = next(t for t in tasks if t['name'] == 'Store private probe on controller')
        template = capture['ansible.builtin.copy']['content']
        self.assertIn('dict(execution_evidence_commands | zip(evidence.stdout))', template)
        self.assertIn('zip(evidence.stdout[(execution_evidence_commands | length):])', template)
        # Verify mapping against simulated CLI responses; no SSH needed.
        env.filters['combine'] = lambda left, right: {**left, **right}
        env.filters['to_nice_json'] = __import__('json').dumps
        env.globals['now'] = lambda **kwargs: '2025-01-28T14:00:00Z'
        for full, bulk, expected_ports in profiles:
            base = expression.render(full_evidence=full, bulk_lldp=bulk)
            selected = ports.render(route_ports=['26', '28'], full_evidence=full, bulk_lldp=bulk)
            detail_commands = details.render(execution_detail_ports=selected)
            raw = 'Running configuration: sample'
            output = ['base-' + str(i) for i in range(len(base))] + ['detail-' + port for port in selected]
            for phase, post_guard in [
                ('probe', {'stdout': []}),
                ('apply_probe', {'stdout': ['', raw, 'dirty']}),
                ('save_probe', {'stdout': ['saved', '', raw, 'clean']}),
            ]:
                rendered = env.from_string(template).render(
                    phase=phase, applied={}, approved_commands=[],
                    inventory_hostname='test', ansible_host='192.0.2.1',
                    guard={'stdout': ['', raw, 'clean']}, post_guard=post_guard,
                    execution_detail_ports=selected, execution_evidence_commands=base,
                    evidence={'stdout': output})
                if isinstance(rendered, str):
                    rendered = __import__('json').loads(rendered)
                self.assertEqual(rendered['commands']['show running-config'], raw)
                self.assertEqual(rendered['commands']['show config status'], 'dirty' if phase == 'apply_probe' else 'clean')
                self.assertEqual(rendered['commands']['details'], {port: 'detail-' + port for port in selected})
                self.assertEqual({cmd: rendered['commands'][cmd] for cmd in base}, dict(zip(base, output)))

        self.assertNotIn("'show version':", template)
        self.assertNotIn("'show authentication':", template)
        self.assertTrue(task['no_log'])
        self.assertTrue(capture['no_log'])


    def test_save_probe_batches_write_and_capture_after_guard(self):
        import yaml
        from jinja2.nativetypes import NativeEnvironment
        playbook = Path(__file__).resolve().parents[2] / 'ansible/playbooks/04_execute_vlan.yml'
        play = yaml.safe_load(playbook.read_text())[0]
        tasks = {t['name']: t for t in play['tasks']}
        env = NativeEnvironment()
        env.filters['bool'] = bool
        commands = env.from_string(play['vars']['post_write_commands'])
        read = ['no page', 'show running-config', 'show config status']
        self.assertEqual(commands.render(phase='apply_probe'), read)
        self.assertEqual(commands.render(phase='save_probe'), ['write memory'] + read)
        self.assertEqual(commands.render(phase='save_probe', profile_save=True), read)
        self.assertEqual(tasks['Save only previously verified running configuration']['when'], "phase == 'save'")
        guard = tasks['Check exact running configuration before any write']['ansible.builtin.assert']['that']
        self.assertTrue(any("hash('sha256')" in check for check in guard))
        post = tasks['Read post-write running configuration and save status']
        self.assertEqual(post['arubanetworks.aos_switch.arubaoss_command']['commands'], '{{ post_write_commands }}')
        self.assertTrue(post['no_log'])
        self.assertLess(list(tasks).index('Check exact running configuration before any write'),
                        list(tasks).index('Read post-write running configuration and save status'))
        checks = tasks['Validate post-write capture']['ansible.builtin.assert']['that']
        self.assertTrue(any('post_guard.stdout[-2]' in check and "hash('sha256')" in check for check in checks))
        self.assertTrue(any('post_guard.stdout[-1]' in check and 'clean_config_status' in check for check in checks))


    def test_third_party_transceiver_port_marker(self):
        text = """Status and Counters - Port Status
Port Type | Alert Enabled Status Mode
26 100/1000T | No Yes Up 1000FDx
28* 1000LH | No Yes Up 1000FDx NA off
* third-party transceiver
"""
        self.assertEqual(port_table(text), {'26': (True, True), '28': (True, True)})
        with self.assertRaises(Blocked):
            port_table(text + "\n28 1000LH | No Yes Up 1000FDx")
        with self.assertRaises(Blocked):
            port_table(text + "\n27* SFP | malformed")


class ParallelSaveOrderTests(unittest.TestCase):
    def test_batches_require_verified_route_and_prior_batch(self):
        ids = list(range(1, 7))
        plan = {'devices': [{'id': pk, 'commands': ['fixture']} for pk in ids]}
        events = []
        def add(code, device, stage):
            self.assertTrue(progress_allowed(plan, events, code, device, stage, parallel_save=True))
            events.append({'code': code, 'device': device, 'stage': stage})
        for pk in ids:
            add('preflight-ok', pk, 'preflight')
        add('neighbors-ok', None, 'preflight')
        for pk in ids:
            add('check-mode-ok', pk, 'preflight')
        for pk in ids:
            add('apply-start', pk, 'applying')
            add('apply-ok', pk, 'applying')
            add('verify-ok', pk, 'applying')
        for pk in ids:
            add('verify-ok', pk, 'verifying')
        self.assertFalse(progress_allowed(plan, events, 'save-start', 1, 'saving', parallel_save=True))
        add('neighbors-ok', None, 'verifying')
        add('save-start', 1, 'saving')
        self.assertFalse(progress_allowed(plan, events, 'save-start', 2, 'saving'))
        for pk in (2, 3, 4):
            add('save-start', pk, 'saving')
        self.assertFalse(progress_allowed(plan, events, 'save-start', 5, 'saving', parallel_save=True))
        self.assertFalse(progress_allowed(plan, events, 'sync-ok', 1, 'syncing', parallel_save=True))
        for pk in (4, 2, 1, 3):
            add('save-ok', pk, 'saving')
        add('save-start', 5, 'saving')
        add('save-start', 6, 'saving')
        add('save-ok', 6, 'saving')
        add('save-ok', 5, 'saving')
        for pk in ids:
            add('sync-ok', pk, 'syncing')
        self.assertTrue(completion_allowed(plan, events, 'live'))


class SharedSaveGuardTests(unittest.TestCase):
    def test_aoss_save_guard_omits_only_unused_pre_save_status(self):
        import yaml
        from jinja2.nativetypes import NativeEnvironment
        playbook = Path(__file__).resolve().parents[2] / 'ansible/playbooks/04_execute_vlan.yml'
        play = yaml.safe_load(playbook.read_text())[0]
        template = NativeEnvironment().from_string(play['vars']['guard_commands'])
        base = ['no page', 'show running-config']
        for phase in ('save', 'save_probe'):
            self.assertEqual(template.render(phase=phase), base)
        for phase in ('check', 'probe_check', 'apply', 'apply_probe', 'probe'):
            self.assertEqual(template.render(phase=phase), base+['show config status'])
        tasks = {t['name']: t for t in play['tasks']}
        self.assertEqual(tasks['Profile write memory only']['arubanetworks.aos_switch.arubaoss_command']['commands'], ['write memory'])
        self.assertEqual(tasks['Profile write memory only']['when'], "phase == 'save_probe' and (profile_save | default(false) | bool)")
        self.assertLess(list(tasks).index('Check exact running configuration before any write'), list(tasks).index('Profile write memory only'))
