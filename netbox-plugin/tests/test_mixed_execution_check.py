"""Check-only mixed plans; never contact real equipment."""
import sys
from pathlib import Path
import unittest
from unittest.mock import patch, Mock
from copy import deepcopy

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'netbox-plugin/netbox_l2_topology'))
from planner.execution import validate_payload, execution_mode_allowed, Blocked
from planner.approval import record, digest
import test_cx_vlan_planner as fixtures


class MixedExecutionCheckTests(unittest.TestCase):
    def setUp(self):
        case = fixtures.CXPlannerTests()
        case.setUp()
        self.payload = record({}, case.build(), case.devices)

    def test_mode_gate_and_tampered_marker(self):
        p = self.payload['plan']
        self.assertTrue(execution_mode_allowed(p, 'check'))
        self.assertFalse(execution_mode_allowed(p, 'live'))
        self.assertFalse(execution_mode_allowed(p, 'check', rollback=True))
        self.assertTrue(execution_mode_allowed(p, 'live', allow_cx_live=True))
        self.assertTrue(execution_mode_allowed(p, 'check', rollback=True, allow_cx_live=True))
        with self.assertRaises(Blocked):
            validate_payload(self.payload, digest(self.payload))
        self.assertEqual(validate_payload(self.payload, digest(self.payload), allow_cx_check=True), p)
        p.pop('cx_route')
        self.assertFalse(execution_mode_allowed(p, 'live'))
        with self.assertRaises(Blocked):
            validate_payload(self.payload, digest(self.payload), allow_cx_check=True)

    def test_regeneration_rejects_changed_cx_commands(self):
        self.payload['plan']['devices'][1]['commands'].append('write memory')
        with self.assertRaises(Blocked):
            validate_payload(self.payload, digest(self.payload), allow_cx_check=True)


@unittest.skipUnless((ROOT/'netbox_l2_sync/execution_worker.py').exists(), 'controller not in plugin archive')
class MixedWorkerChecks(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT/'netbox_l2_sync'))
        import execution_worker
        self.worker = execution_worker
        case = fixtures.CXPlannerTests()
        case.setUp()
        self.payload = record({}, case.build(), case.devices)
        self.plan = self.payload['plan']
        self.docs = {str(k): v['normalized'] for k, v in case.snaps.items()}

    def test_no_cx_live_invocation(self):
        row = self.plan['devices'][1]
        with patch.dict('os.environ', {'NETBOX_L2_CX_APPLY_LIVE': '0'}):
            with self.assertRaises(Blocked):
                self.worker.invoke(None, None, row, 'apply_probe', live=True)
            with self.assertRaises(Blocked):
                self.worker.invoke(None, None, row, 'save_probe', live=True)

    def test_check_execution_never_enters_write_phases(self):
        captures = {r['id']: ({'platform': self.docs[str(r['id'])]['platform'],
                               'commands': {'show running-config': 'test'},
                               'check_mode_ok': True}, self.docs[str(r['id'])])
                    for r in self.plan['devices']}
        job = {'id': 1, 'claim_token': 'token', 'mode': 'check', 'payload': self.payload,
               'digest': digest(self.payload), 'baseline': self.docs}
        api = Mock()
        w = self.worker
        with patch.object(w, 'preflight_capture', side_effect=lambda api, playbook, row, ports, **kw: captures[row['id']]), \
             patch.object(w, 'live_device', return_value=[]), \
             patch.object(w.cx_execution, 'live_device', return_value=[]), \
             patch.object(w, 'validate_neighbors'), patch.object(w, 'invoke') as invoke:
            w.execute(api, None, job)
        invoke.assert_not_called()
        events = [c.args[2] for c in api.req.call_args_list]
        self.assertEqual(events[-1]['outcome'], 'checked')
        self.assertEqual([e['device'] for e in events if e.get('code') == 'check-mode-ok'], [1, 2])
        self.assertFalse(any(e.get('code') in ('apply-start', 'save-start', 'sync-ok') for e in events))

    def test_mixed_reciprocal_lldp_and_mismatch(self):
        w = self.worker
        def peer(port, remote, name, ip):
            return dict(local_port=port, remote_port_id=remote, port_description=remote,
                        sys_name=name, management_ips=[ip])
        a, b = self.plan['devices']
        x = peer('26', '1/1/23', b['name'], b['inventory']['ip'])
        y = peer('1/1/23', '26', a['name'], a['inventory']['ip'])
        # Use the actual fixture identity for both ends.
        def source(row, commands):
            return dict(inventory_name=row['name'], management_ip=row['inventory']['ip'], commands=commands)
        captures = {1: (source(a, {w.SUMMARY_LLDP: 'LocalPort ChassisId PortId SysName\n26 | fixture', w.BULK_LLDP: 'detail'}), self.docs['1']),
                    2: (source(b, {}), self.docs['2'])}
        with patch.object(w, 'parse_summary', return_value=[x]), \
             patch.object(w, 'parse_bulk_details', return_value=([x], [x])), \
             patch.object(w, 'cx_lldp_rows', return_value=([y], [y])):
            w.validate_neighbors(self.plan, captures, Mock())
            y['remote_port_id'] = y['port_description'] = '25'
            with self.assertRaises(Blocked):
                w.validate_neighbors(self.plan, captures, Mock())


    def test_live_job_without_controller_gate_never_probes(self):
        job = {'id': 2, 'claim_token': 'token', 'mode': 'live',
               'payload': self.payload, 'digest': digest(self.payload),
               'baseline': self.docs, 'cx_live_authorized': True}
        api = Mock()
        with patch.dict('os.environ', {'NETBOX_L2_CX_APPLY_LIVE': '0'}), \
             patch.object(self.worker, 'preflight_capture') as preflight:
            self.worker.execute(api, None, job)
        preflight.assert_not_called()
        self.assertEqual(api.req.call_args_list[-1].args[2]['outcome'], 'failed')

    def test_live_job_without_server_gate_never_probes(self):
        job = {'id': 2, 'claim_token': 'token', 'mode': 'live',
               'payload': self.payload, 'digest': digest(self.payload),
               'baseline': self.docs, 'cx_live_authorized': False}
        api = Mock()
        with patch.dict('os.environ', {'NETBOX_L2_CX_APPLY_LIVE': '1'}), \
             patch.object(self.worker, 'preflight_capture') as preflight:
            self.worker.execute(api, None, job)
        preflight.assert_not_called()
        self.assertEqual(api.req.call_args_list[-1].args[2]['outcome'], 'failed')


    def mocked_cycle(self, *, rollback=False, drift=False, parallel_save=False, save_failure=False,
                     reuse_save=False):
        from contextlib import ExitStack
        from planner.execution import rollback_plan, progress_allowed, completion_allowed
        from planner.precheck import raw_hash
        w = self.worker
        raw_before = {1: 'AOS-S original', 2: (
            'Current configuration:\n!Version AOS-CX PL.10.18.0001\n'
            'hostname CX2\nvlan 1,29,40\ninterface 1/1/7\n    vlan access 29\n'
            'interface 1/1/23\n    vlan trunk native 1\n    vlan trunk allowed all\n'
            'interface 1/1/24\n    vlan trunk native 1\n    vlan trunk allowed all\n'
            'interface 1/1/25\n    vlan trunk native 1\n    vlan trunk allowed 1,29,40\n')}
        raw_after = {1: 'AOS-S modified', 2: raw_before[2].replace(
            'vlan 1,29,40\n', 'vlan 1,29,40\nvlan 220\n    name Cam\n').replace(
            'vlan access 29', 'vlan access 220')}
        docs_after = deepcopy(self.docs)
        docs_after['2'] = w.cx_execution.expected_document(self.docs['2'], self.plan['devices'][1], 220)
        for row in self.plan['devices']:
            row['source_hash'] = raw_hash(raw_before[row['id']])
        approved_digest = digest(self.payload)
        job = dict(id=3, claim_token='token', mode='live', payload=self.payload,
                   digest=approved_digest, baseline=self.docs, cx_live_authorized=True,
                   parallel_save=parallel_save)
        effective = self.plan
        if rollback:
            hashes = {str(k): raw_hash(v) for k, v in raw_after.items()}
            job['rollback'] = {'post_hashes': hashes, 'restore': {
                '1': {'normalized': self.docs['1']},
                '2': w.cx_execution.restoration_target(raw_before[2], self.docs['2'])}}
            job['baseline'] = docs_after
            effective = rollback_plan(self.payload, approved_digest, hashes, allow_cx=True)
        from threading import Barrier
        barrier = Barrier(2, timeout=5) if parallel_save and not drift else None
        changed, saved = set(), set()
        calls, events = [], []
        stage = 'preflight'
        def capture(row):
            pk = row['id']
            is_after = (pk in changed) != rollback
            raw = (raw_after if is_after else raw_before)[pk]
            if drift and pk == 2 and pk in changed:
                raw = raw.replace('hostname CX2', 'hostname Unexpected')
            doc = (docs_after if is_after else self.docs)[str(pk)]
            return ({'platform': doc['platform'], 'check_mode_ok': True,
                     'commands': {'show running-config': raw,
                                  'show interfaces brief': '', 'show vlans': '',
                                  'show capacities-status vlan-count': '',
                                  'checkpoint diff startup-config running-config': 'No difference in configs.',
                                  'show config status': 'Running configuration is the same as the startup configuration.'}},
                    deepcopy(doc))
        def invoke(api, playbook, row, phase, **kw):
            pk = row['id']
            calls.append((phase, pk))
            if phase == 'apply_probe':
                self.assertTrue(kw['live'])
                self.assertEqual(kw['expected'], raw_hash(capture(row)[0]['commands']['show running-config']))
                changed.add(pk)
            if phase == 'save_probe':
                self.assertTrue(kw['live'])
                self.assertEqual(set(changed), {1, 2})
                self.assertEqual(kw['expected'], raw_hash(capture(row)[0]['commands']['show running-config']))
                if barrier:
                    self.assertEqual({e['device'] for e in events if e.get('code') == 'save-start'}, {1, 2})
                    barrier.wait()
                if save_failure and pk == 2:
                    raise RuntimeError('fixture failure')
                saved.add(pk)
                order = [2, 1] if rollback else [1, 2]
                candidate = 2 if reuse_save else None
                self.assertEqual(kw['minimal_save'], (parallel_save or pk != order[-1]) and pk != candidate)
                self.assertEqual(kw.get('stamp_save', False), pk == candidate)
                if kw['minimal_save']:
                    source, _ = capture(row)
                    source['evidence_profile'] = 'minimal-save'
                    return source, None
            return capture(row)
        def request(path, method, data):
            nonlocal stage
            if path.endswith('progress/'):
                stage = data.get('stage', stage)
                if not progress_allowed(effective, events, data['code'], data['device'], stage,
                                        parallel_save=parallel_save):
                    raise AssertionError('Invalid event order')
                events.append(dict(data, stage=stage))
            return {}
        api = Mock()
        api.req.side_effect = request
        def upload(api, row, result):
            self.assertIsInstance(result[1], dict)
            self.assertNotEqual(result[0].get('evidence_profile'), 'minimal-save')
            return {'id': row['id']+10, 'device': row['id'],
                    'source_hash': raw_hash(result[0]['commands']['show running-config'])}
        with ExitStack() as stack:
            stack.enter_context(patch.dict('os.environ', {'NETBOX_L2_CX_APPLY_LIVE': '1',
                                                            'NETBOX_L2_REUSE_SAVE_SYNC': '1' if reuse_save else '0'}))
            if reuse_save:
                stack.enter_context(patch.object(w, 'reusable_save', return_value=2))
            stack.enter_context(patch.object(w, 'preflight_capture', side_effect=lambda api, playbook, row, ports, **kw: capture(row)))
            stack.enter_context(patch.object(w, 'invoke', side_effect=invoke))
            stack.enter_context(patch.object(w, 'live_device', return_value=[]))
            stack.enter_context(patch.object(w.cx_execution, 'live_device', return_value=[]))
            stack.enter_context(patch.object(w, 'validate_neighbors'))
            stack.enter_context(patch.object(w, 'verify_membership'))
            stack.enter_context(patch.object(w, 'verify_outside_vlan'))
            stack.enter_context(patch.object(w, 'verify_restored'))
            stack.enter_context(patch.object(w.cx_execution, 'operational'))
            stack.enter_context(patch.object(w.cx_execution, 'capacity', return_value=(len((self.docs if rollback else docs_after)['2']['vlans']), 512)))
            stack.enter_context(patch('planner.execution.port_table', return_value={'26': (True, True)}))
            stack.enter_context(patch('planner.execution.vlan_table', return_value=(256, {int(k): None for k in self.docs['1']['vlans']})))
            stack.enter_context(patch.object(w, 'upload', side_effect=upload))
            w.execute(api, None, job)
        if drift:
            self.assertEqual(api.req.call_args_list[-1].args[2]['outcome'], 'failed')
            self.assertFalse(saved)
            self.assertFalse(any(code == 'save_probe' for code, _ in calls))
        elif save_failure:
            self.assertEqual(api.req.call_args_list[-1].args[2]['outcome'], 'failed')
            self.assertEqual(saved, {1})
            self.assertFalse(any(e.get('code') == 'sync-ok' for e in events))
            self.assertEqual({e['device'] for e in events if e.get('code') == 'save-ok'}, {1})
        else:
            self.assertEqual(api.req.call_args_list[-1].args[2]['outcome'], 'succeeded')
            order = [2, 1] if rollback else [1, 2]
            self.assertEqual([pk for phase, pk in calls if phase == 'apply_probe'], order)
            if parallel_save:
                self.assertCountEqual([pk for phase, pk in calls if phase == 'save_probe'], order)
                last_write = max(i for i, (phase, _) in enumerate(calls) if phase == 'save_probe')
                self.assertCountEqual([pk for phase, pk in calls[last_write+1:] if phase == 'probe'],
                                      [pk for pk in order if not reuse_save or pk != 2])
            else:
                self.assertEqual([pk for phase, pk in calls if phase == 'save_probe'], order)
            self.assertTrue(completion_allowed(effective, events, 'live'))

    def test_mocked_mixed_live_cycle(self):
        self.mocked_cycle()

    def test_mocked_mixed_rollback_cycle(self):
        self.mocked_cycle(rollback=True)

    def test_mocked_cx_raw_drift_blocks_save(self):
        self.mocked_cycle(drift=True)

    def test_parallel_mixed_save(self):
        self.mocked_cycle(parallel_save=True)

    def test_parallel_mixed_rollback_save(self):
        self.mocked_cycle(rollback=True, parallel_save=True)

    def test_parallel_save_failure_joins_and_blocks_sync(self):
        self.mocked_cycle(parallel_save=True, save_failure=True)


    def test_parallel_save_reuse_only_selected_capture(self):
        self.mocked_cycle(parallel_save=True, reuse_save=True)
        self.mocked_cycle(parallel_save=True, reuse_save=True, rollback=True)
