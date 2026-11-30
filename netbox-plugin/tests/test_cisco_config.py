"""C2 parser evidence regression fixtures (no device connections)."""
import importlib.util
from pathlib import Path
import json
import tempfile
import unittest

PATH = Path(__file__).resolve().parents[2] / 'parsers/cisco_ios.py'


@unittest.skipUnless(PATH.is_file(), 'controller not in plugin archive')
class CiscoConfigTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('cisco_config_fixture', PATH)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def test_ranges_and_invalid(self):
        self.assertEqual(self.m.vlan_ids('1,3,9-11'), [1,3,9,10,11])
        self.assertEqual(self.m.vlan_ids('none'), [])
        self.assertEqual(len(self.m.vlan_ids('all')), 4094)
        for value in ('0','4095','10-1','1,,3'):
            with self.assertRaises(ValueError):
                self.m.vlan_ids(value)

    def test_trunk_evidence_and_missing_native(self):
        text = """Port Mode Encapsulation Status Native vlan
Fa0/5 on 802.1q trunking 1
Gi0/1 on 802.1q trunking 200

Port Vlans allowed on trunk
Fa0/5 10,504
Gi0/1 1-4094

Port Vlans allowed and active in management domain
Fa0/5 10,504
Gi0/1 1,10,200,504

Port Vlans in spanning tree forwarding state and not pruned
Fa0/5 10
Gi0/1 1,10,200,504"""
        parsed = self.m.trunk_table(text)
        self.assertNotIn(1, parsed['FastEthernet0/5']['allowed_vlans'])
        self.assertEqual(parsed['GigabitEthernet0/1']['native_vlan'], 200)
        self.assertEqual(parsed['FastEthernet0/5']['forwarding_vlans'], [10])
        with self.assertRaises(ValueError):
            self.m.trunk_table(text.rsplit('\n',1)[0])

    def test_vlan_table_continuation_and_reserved(self):
        text = """VLAN Name Status Ports
---- ---- ---- ----
1 default active Fa0/1, Fa0/2,
                 Fa0/3
10 DMZ active
1002 fddi-default act/unsup"""
        x = self.m.vlan_table(text)
        self.assertEqual(x['1']['untagged_ports'], ['FastEthernet0/1','FastEthernet0/2','FastEthernet0/3'])
        self.assertTrue(x['1002']['system_reserved'])

    def fixture(self):
        raw = 'hostname (test-cisco)CatalystTest\ninterface Vlan310\n ip address 192.0.2.20 255.255.255.0\nend'
        ports = ['Fa0/'+str(n) for n in range(1,25)] + ['Gi0/1','Gi0/2']
        status = ['Port Name Status Vlan Duplex Speed Type']
        switchports = []
        for p in ports:
            trunk = p == 'Gi0/1'
            status.append(f'{p}    {"connected" if trunk else "notconnect"}    {"trunk" if trunk else "1"} auto auto 10/100BaseTX')
            switchports.append(f'Name: {p}\nAdministrative Mode: {"trunk" if trunk else "static access"}\nOperational Mode: {"trunk" if trunk else "down"}\nAccess Mode VLAN: 1 (default)')
        return {'platform':'cisco_ios','inventory_name':'test-cisco','management_ip':'192.0.2.20',
                'netbox_model':'WS-C2960-24TT-L','collected_utc':'2025-01-30T20:00:00Z',
                'commands':{
                    'show running-config':'Current configuration : 100 bytes\n'+raw,
                    'show startup-config':'Using 100 out of 65536 bytes\n'+raw,
                    'show privilege':'Current privilege level is 15',
                    'show version':'Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(50)SE3,\nModel number : WS-C2960-24TT-L',
                    'show inventory':'PID: WS-C2960-24TT-L',
                    'show vlan brief':'VLAN Name Status Ports\n1 default active Fa0/1\n200 VLAN0200 active\n1002 fddi-default act/unsup',
                    'show interfaces status':'\n'.join(status),
                    'show interfaces switchport':'\n\n'.join(switchports),
                    'show interfaces trunk':'Port Mode Encapsulation Status Native vlan\nGi0/1 on 802.1q trunking 200\nPort Vlans allowed on trunk\nGi0/1 1-4094\nPort Vlans allowed and active in management domain\nGi0/1 1,200\nPort Vlans in spanning tree forwarding state and not pruned\nGi0/1 200',
                    'show spanning-tree summary':'Switch is in rapid-pvst mode',
                    'show vtp status':'VTP Operating Mode : Transparent\nConfiguration Revision : 0\nMaximum VLANs supported locally : 255\nNumber of existing VLANs : 3',
                    'show etherchannel summary':'Number of channel-groups in use: 0',
                    'show ip dhcp snooping':'Switch DHCP snooping is disabled\nDHCP snooping is configured on following VLANs:\nnone\nDHCP snooping is operational on following VLANs:\nnone\nInsertion of option 82 is enabled',
                    'show ip ssh':'SSH Enabled - version 1.99'}}

    def parse(self, fixture):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'raw.json'
            path.write_text(json.dumps(fixture))
            return self.m.parse_snapshot(path)

    def test_snapshot(self):
        doc = self.parse(self.fixture())
        self.assertEqual(doc['schema_version'], 3)
        self.assertEqual(len(doc['interfaces']), 26)
        trunk = doc['interfaces']['GigabitEthernet0/1']
        self.assertTrue(trunk['trunk_allowed_all'])
        self.assertEqual(trunk['untagged_vlan'], 200)
        self.assertEqual(trunk['tagged_vlans'], [1])
        self.assertEqual(trunk['forwarding_vlans'], [200])
        self.assertEqual(doc['management']['startup_state'], 'clean')
        self.assertFalse(doc['dhcp_snooping']['enabled'])
        self.assertTrue(doc['dhcp_snooping']['option_82'])

    def test_dirty_and_bad_identity(self):
        source = self.fixture()
        source['commands']['show startup-config'] = source['commands']['show startup-config'].replace('end','no lldp run\nend')
        self.assertEqual(self.parse(source)['management']['startup_state'],'dirty')
        source['management_ip'] = '192.0.2.30'
        with self.assertRaises(ValueError):
            self.parse(source)

    def test_truncated_capture_rejected(self):
        source = self.fixture()
        source['commands']['show interfaces status'] = source['commands']['show interfaces status'].rsplit('\n',1)[0]
        with self.assertRaises(ValueError):
            self.parse(source)

    def validate(self, doc):
        path = PATH.parents[1] / 'netbox-plugin/netbox_l2_topology/config_schema.py'
        spec = importlib.util.spec_from_file_location('cisco_schema_fixture', path)
        schema = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(schema)
        return schema.validate_normalized(doc)

    def test_netbox_schema_accepts_observation(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        self.assertEqual(self.validate(doc), doc)

    def test_netbox_schema_rejects_inconsistent_membership(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        doc['vlans']['200']['untagged_ports'] = []
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_netbox_schema_rejects_unknown_nested_field(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        doc['interfaces']['FastEthernet0/1']['password'] = 'fixture'
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_netbox_schema_rejects_forwarding_without_active(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        doc['interfaces']['GigabitEthernet0/1']['forwarding_vlans'] = [999]
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_netbox_schema_rejects_unknown_port_membership(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        doc['interfaces']['FastEthernet0/1']['membership_known'] = False
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_netbox_schema_rejects_all_with_explicit_list(self):
        doc = self.parse(self.fixture())
        doc.pop('metadata')
        doc['interfaces']['GigabitEthernet0/1']['allowed_vlans'] = [1,200]
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_display_preserves_trunk_and_vtp_evidence(self):
        path = PATH.parents[1] / 'netbox-plugin/netbox_l2_topology/config_display.py'
        spec = importlib.util.spec_from_file_location('cisco_display_fixture', path)
        display = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(display)
        view = display.build_display(self.parse(self.fixture()))
        trunk = next(p for p in view['ports'] if p['port'] == 'GigabitEthernet0/1')
        self.assertEqual(trunk['allowed_display'], 'All (1–4094)')
        self.assertEqual(trunk['forwarding_display'], '200')
        self.assertTrue(any(g['title'] == 'VTP' for g in view['management_groups']))
        self.assertEqual(view['ports'][1]['port'], 'FastEthernet0/2')

    def extended_fixture(self):
        source = self.fixture()
        cmds = source['commands']
        body = ('interface FastEthernet0/1\n'
                ' description A full access description that exceeds the status column\n'
                ' switchport mode access\n'
                ' switchport access vlan 1\n'
                ' switchport port-security\n'
                ' switchport port-security maximum 7\n'
                ' switchport port-security violation restrict\n'
                ' spanning-tree portfast\n'
                ' spanning-tree bpduguard enable\n'
                ' ip dhcp snooping trust\n'
                'interface FastEthernet0/2\n'
                ' switchport mode trunk\n'
                ' switchport trunk native vlan 200\n'
                ' switchport trunk allowed vlan 1,200\n'
                ' shutdown\n'
                '!')
        for cmd in ('show running-config', 'show startup-config'):
            cmds[cmd] = cmds[cmd].replace('interface Vlan310', body + '\ninterface Vlan310')
            cmds[cmd] = cmds[cmd].replace('\nend', '\nip default-gateway 192.0.2.1\nusername fixture secret NOT_A_REAL_SECRET\nend')
        cmds['show interfaces switchport'] = cmds['show interfaces switchport'].replace(
            'Name: Fa0/2\nAdministrative Mode: static access',
            'Name: Fa0/2\nAdministrative Mode: trunk\nTrunking Native Mode VLAN: 200\nTrunking VLANs Enabled: 1,200')
        cmds['show interfaces status'] = cmds['show interfaces status'].replace('Fa0/2    notconnect', 'Fa0/2    disabled')
        return source

    def test_extended_configured_trunk_is_not_operational_membership(self):
        doc = self.parse(self.extended_fixture())
        port = doc['interfaces']['FastEthernet0/2']
        self.assertEqual(port['configured']['trunk_allowed_vlans'], [1, 200])
        self.assertEqual(port['configured']['trunk_native_vlan'], 200)
        self.assertEqual(port['configured']['trunk_source'], 'switchport')
        self.assertEqual(port['forwarding_vlans'], [])
        self.assertFalse(port['membership_known'])
        self.assertFalse(port['admin_enabled'])
        self.assertNotIn('FastEthernet0/2', doc['vlans']['200']['untagged_ports'])
        doc.pop('metadata')
        self.assertEqual(self.validate(doc), doc)

    def test_extended_security_and_svi(self):
        doc = self.parse(self.extended_fixture())
        port = doc['interfaces']['FastEthernet0/1']
        cfg = port['configured']
        self.assertTrue(cfg['port_security_enabled'])
        self.assertEqual(cfg['port_security_maximum'], 7)
        self.assertEqual(cfg['port_security_violation'], 'restrict')
        self.assertTrue(cfg['portfast'])
        self.assertTrue(cfg['bpduguard'])
        self.assertTrue(cfg['dhcp_snooping_trust'])
        self.assertIn('exceeds', port['name'])
        self.assertEqual(doc['svis']['310']['ip_address'], '192.0.2.20/24')
        self.assertEqual(doc['configured_management']['default_gateway'], '192.0.2.1')

    def test_extended_counts_do_not_leak_unparsed_text(self):
        doc = self.parse(self.extended_fixture())
        stats = doc['parse_stats']
        self.assertEqual(stats['command_statements'], stats['recognized_statements'] + stats['unsupported_statements'])
        self.assertGreater(stats['recognized_statements'], 0)
        self.assertEqual(stats['unsupported_statements'], 1)
        self.assertNotIn('NOT_A_REAL_SECRET', json.dumps(doc))
        doc.pop('metadata')
        doc['parse_stats']['unsupported_statements'] += 1
        with self.assertRaises(ValueError):
            self.validate(doc)

    def test_legacy_schema_3_remains_valid(self):
        doc = self.parse(self.fixture())
        for key in ('metadata','svis','configured_management','parse_stats'):
            doc.pop(key)
        for port in doc['interfaces'].values():
            port.pop('configured')
        self.assertEqual(self.validate(doc), doc)

    def test_extended_invalid_configured_vlan_rejected(self):
        doc = self.parse(self.extended_fixture())
        doc.pop('metadata')
        doc['interfaces']['FastEthernet0/2']['configured']['trunk_allowed_vlans'] = [4095]
        with self.assertRaises(ValueError):
            self.validate(doc)
