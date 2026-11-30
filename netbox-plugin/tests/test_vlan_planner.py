import sys
import unittest
from pathlib import Path
from copy import deepcopy

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'netbox_l2_topology'))
from planner.core import candidates, plan, selection_inputs
from planner.graph import Topology
from planner.validation import membership_errors
from planner.aruba import commands


def fixture(i, with_vlan=False):
    ip = f'192.0.2.{i}'
    device = {'name': f'SW{i}', 'platform': 'arubaos-switch', 'manufacturer': 'aruba',
              'model': '2530-24', 'active': True, 'ip': ip}
    vlans = {'29': {'name': 'Users', 'untagged_ports': [7], 'tagged_ports': [25, 26]},
             '40': {'name': 'Management', 'untagged_ports': [], 'tagged_ports': [25, 26],
                    'ip_address': ip + '/24', 'ip_assignment': 'static'}}
    interfaces = {str(p): {'untagged_vlan': 29 if p == 7 else None,
                           'tagged_vlans': [] if p == 7 else [29, 40],
                           'admin_enabled': None} for p in (7, 25, 26)}
    if with_vlan:
        vlans['220'] = {'name': 'Cam', 'untagged_ports': [], 'tagged_ports': [25]}
        interfaces['25']['tagged_vlans'].append(220)
    doc = {'platform': 'aruba_aoss', 'schema_version': 1,
           'identity': {'inventory_name': device['name'], 'hostname': device['name'],
                        'management_ip': ip, 'firmware': 'YB.16.11.0021'},
           'parse_stats': {'unsupported_statements': 0}, 'vlans': vlans,
           'interfaces': interfaces, 'management': {'max_vlans': 256}}
    return device, {'id': i, 'platform': 'aruba_aoss', 'parser_schema': 1,
                    'source_hash': 'a' * 64, 'raw_available': True,
                    'collected_at': '2025-01-20T12:00:00+00:00', 'normalized': doc}


def edge(i, a, ap, b, bp, **kw):
    return dict(id=i, a_device=a, a_port=str(ap), b_device=b, b_port=str(bp),
                **{'status': 'verified', 'allow_automation': True, 'manual_lock': False,
                   'last_seen': '2025-01-20T12:00:00+00:00', **kw})


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.devices, self.snaps = {}, {}
        for i in range(1, 5):
            self.devices[i], self.snaps[i] = fixture(i, i == 1)
        self.links = [edge(11, 1, 26, 2, 25), edge(12, 2, 26, 3, 25)]
        self.graph = Topology(self.links)

    def build(self, **kwargs):
        return plan(self.devices, self.snaps, self.graph,
                    **{'vid': 220, 'source': 1, 'target': 3, 'ports': ['7'], **kwargs})

    def test_extend_and_rollback(self):
        before = deepcopy(self.snaps)
        p = self.build()
        self.assertEqual(p['status'], 'preview')
        self.assertEqual([d['id'] for d in p['devices']], [1, 2, 3])
        self.assertEqual(p['devices'][0]['commands'], ['vlan 220 tagged 26'])
        self.assertIn('vlan 220 untagged 7', p['devices'][2]['commands'])
        self.assertEqual(p['devices'][2]['rollback_commands'][0], 'vlan 29 untagged 7')
        self.assertEqual(p['devices'][2]['rollback_commands'][-1], 'no vlan 220')
        self.assertEqual(self.snaps, before)

    def test_candidates(self):
        rows = candidates(self.devices, self.snaps, self.graph, 220, 3)
        self.assertEqual(rows[0]['source'], 1)
        self.assertEqual(rows[0]['path'], [11, 12])

    def test_local_noop(self):
        p = self.build(vid=29, source=None, local=True)
        self.assertEqual(p['status'], 'noop')
        self.assertEqual(p['devices'][0]['commands'], [])

    def test_local_create(self):
        p = self.build(vid=300, source=None, local=True, name='Lab')
        self.assertEqual(p['status'], 'preview')
        self.assertEqual(p['devices'][0]['commands'][:3], ['vlan 300', 'name "Lab"', 'exit'])

    def test_local_map_selection_ignores_new_source_flag(self):
        inputs = selection_inputs(vid=100, target=3, source=3, path=[], ports=['7'],
                                  new_source=True, name='testansible')
        self.assertTrue(inputs['local'])
        self.assertIsNone(inputs['source'])
        self.assertFalse(inputs['new_source'])
        result = plan(self.devices, self.snaps, self.graph, **inputs)
        self.assertEqual(result['status'], 'preview')
        self.assertEqual(result['path'], [])
        self.assertEqual([row['id'] for row in result['devices']], [3])
        self.assertEqual(result['devices'][0]['commands'],
                         ['vlan 100', 'name "testansible"', 'exit', 'vlan 100 untagged 7'])

    def test_remote_selection_preserves_new_source_and_local_rejects_path(self):
        inputs = selection_inputs(vid=100, target=3, source=1, path=[11, 12], ports=['7'],
                                  new_source=True, name='testansible')
        self.assertTrue(inputs['new_source'])
        self.assertFalse(inputs['local'])
        self.assertEqual(plan(self.devices, self.snaps, self.graph, **inputs)['status'], 'preview')
        inputs = selection_inputs(vid=100, target=3, source=3, path=[11], ports=['7'],
                                  new_source=True, name='testansible')
        with self.assertRaises(ValueError):
            plan(self.devices, self.snaps, self.graph, **inputs)

    def test_local_tagged_only_and_mixed(self):
        for access in ([], ['7']):
            result = self.build(vid=300, source=None, local=True, ports=access,
                                tagged_ports=['25', '26'], name='Lab')
            self.assertEqual(result['status'], 'preview')
            self.assertEqual(result['target_ports'], access)
            self.assertEqual(result['target_tagged_ports'], ['25', '26'])
            self.assertEqual(result['path'], [])
            row = result['devices'][0]
            self.assertEqual(row['id'], 3)
            self.assertIn('vlan 300 tagged 25', row['commands'])
            self.assertIn('vlan 300 tagged 26', row['commands'])
            self.assertIn('no vlan 300 tagged 25', row['rollback_commands'])
            self.assertEqual('vlan 300 untagged 7' in row['commands'], bool(access))
            self.assertEqual(row['changes'][1]['after']['tagged'], [29, 40, 300])

    def test_local_tagged_guards_and_legacy_shape(self):
        with self.assertRaises(ValueError):
            self.build(tagged_ports=['25'])
        with self.assertRaises(ValueError):
            self.build(source=None, local=True, tagged_ports=['7'])
        result = self.build(vid=29, source=None, local=True, ports=[], tagged_ports=['7'])
        self.assertEqual(result['status'], 'blocked')
        self.snaps[3]['normalized']['interfaces']['25']['admin_enabled'] = False
        self.assertEqual(self.build(vid=300, source=None, local=True, ports=[],
                                    tagged_ports=['25'])['status'], 'blocked')
        self.assertNotIn('target_tagged_ports', self.build(vid=300, source=None, local=True))
        inputs = selection_inputs(vid=300, target=3, source=3, path=[], ports=['7'],
                                  new_source=False, name='Lab')
        self.assertNotIn('tagged_ports', inputs)

    def test_integrity(self):
        doc = self.snaps[2]['normalized']
        doc['vlans']['40']['untagged_ports'] = [7]
        self.assertTrue(membership_errors(doc))
        self.assertEqual(self.build()['status'], 'blocked')

    def test_management_and_disabled(self):
        self.assertEqual(self.build(vid=40)['status'], 'blocked')
        self.snaps[3]['normalized']['interfaces']['7']['admin_enabled'] = False
        self.assertEqual(self.build()['status'], 'blocked')

    def test_known_link_is_not_access(self):
        self.graph = Topology(self.links + [edge(13, 3, 7, 4, 25, status='candidate', allow_automation=False)])
        self.assertEqual(self.build()['status'], 'blocked')

    def test_missing_and_unsupported(self):
        del self.snaps[2]
        self.assertEqual(self.build()['status'], 'blocked')
        self.devices[2], self.snaps[2] = fixture(2)
        self.devices[2]['manufacturer'] = 'cisco'
        self.assertEqual(self.build()['status'], 'blocked')

    def test_unapproved_and_ambiguous(self):
        self.graph = Topology([edge(11, 1, 26, 2, 25, allow_automation=False), self.links[1]])
        self.assertEqual(self.build()['status'], 'blocked')
        self.graph = Topology(self.links + [edge(13, 1, 26, 4, 25)])
        self.assertEqual(self.build()['status'], 'blocked')

    def test_equal_paths(self):
        self.graph = Topology(self.links + [edge(13, 1, 25, 4, 25), edge(14, 4, 26, 3, 26)])
        self.assertEqual(self.build()['status'], 'choose_path')
        self.assertEqual(self.build(path=[11, 12])['status'], 'preview')

    def test_new_source(self):
        self.assertEqual(self.build(vid=300)['status'], 'blocked')
        self.assertEqual(self.build(vid=300, new_source=True)['status'], 'preview')

    def test_name_injection(self):
        with self.assertRaises(ValueError):
            commands(220, 'bad"\nwrite memory', [])

    def test_no_commands_on_blocked(self):
        self.snaps[3]['raw_available'] = False
        result = self.build()
        self.assertEqual(result['devices'], [])
        self.assertEqual(result['status'], 'blocked')

    def test_disconnected_source_is_visible(self):
        self.graph = Topology([])
        rows = candidates(self.devices, self.snaps, self.graph, 220, 3)
        self.assertEqual(rows[0]['route_status'], 'no_approved_path')
        self.assertIsNone(rows[0]['path'])

    def test_local_candidate_is_labeled(self):
        rows = candidates(self.devices, self.snaps, self.graph, 220, 1)
        self.assertEqual(rows[0]['route_status'], 'local_only')

    def test_adding_tag_preserves_other_memberships(self):
        result = self.build()
        change = result['devices'][0]['changes'][0]
        self.assertEqual(change['before']['tagged'], [29, 40])
        self.assertEqual(change['after']['tagged'], [29, 40, 220])

    def test_parent_direction_preference(self):
        self.graph = Topology([
            edge(11, 1, 26, 2, 25, parent_device=2),
            edge(12, 2, 26, 3, 25, parent_device=3),
            edge(13, 1, 25, 4, 25, parent_device=1),
            edge(14, 4, 26, 3, 26, parent_device=4)])
        paths, more = self.graph.shortest_paths(1, 3)
        self.assertEqual(paths, [[13, 14], [11, 12]])
        self.assertFalse(more)
        self.assertEqual(self.graph.shortest_paths(1, 3, limit=1), ([[13, 14]], True))
        self.assertEqual(self.graph.route(1, 3, paths[0])[1][0]['direction'], 'parent_to_child')
        self.assertEqual(self.graph.shortest_paths(3, 1)[0][0], [12, 11])

    def test_parent_does_not_enable_disabled_link(self):
        self.graph = Topology([edge(11, 1, 26, 2, 25, parent_device=1, allow_automation=False)])
        self.assertEqual(self.graph.shortest_paths(1, 2), ([], False))

    def test_shared_access_guard(self):
        from planner.core import access_block_reason
        doc = self.snaps[3]['normalized']
        self.assertFalse(access_block_reason(doc, self.graph, 3, '7', {40}))
        self.assertTrue(access_block_reason(doc, self.graph, 3, '25', {40}))
        self.assertTrue(access_block_reason(doc, self.graph, 3, '99', {40}))

    def test_potential_graph_never_approves_ineligible_links(self):
        links = [edge(11, 1, 26, 2, 25, allow_automation=False), edge(12, 2, 26, 3, 25)]
        strict = Topology(links)
        potential = Topology(links, allow_off=True)
        self.assertEqual(strict.shortest_paths(1, 3), ([], False))
        self.assertEqual(potential.shortest_paths(1, 3), ([[11, 12]], False))
        self.assertFalse(potential.route(1, 3, [11, 12])[1][0]['automation'])
        self.assertFalse(links[0]['allow_automation'])
        for overrides in ({'status':'candidate'}, {'status':'manual','manual_lock':False}, {'ambiguous':True}):
            blocked = [dict(links[0], **overrides), links[1]]
            self.assertEqual(Topology(blocked, allow_off=True).shortest_paths(1, 3), ([], False))

    def test_potential_graph_cannot_generate_plan(self):
        self.graph = Topology(self.links, allow_off=True)
        with self.assertRaises(ValueError):
            self.build()
