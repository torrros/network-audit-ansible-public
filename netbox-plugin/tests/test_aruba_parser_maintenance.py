"""Regression tests for the controller parser, using synthetic configurations."""
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[2] / 'parsers' / 'aruba_aoss.py'


@unittest.skipUnless(path.is_file(), 'controller parser not included in plugin-only deployment')
class ArubaParserMaintenanceTests(unittest.TestCase):
    def parse(self, *commands):
        spec = importlib.util.spec_from_file_location('aruba_aoss_test', path)
        parser = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(parser)
        return parser.parse_running('\n'.join(['Running configuration:', 'hostname "test"', *commands]))

    def test_sntp_interval_is_not_mode(self):
        doc = self.parse('sntp unicast', 'sntp 300')
        self.assertEqual(doc['time']['sntp_mode'], 'unicast')
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 1)

    def test_no_timesync(self):
        self.assertEqual(self.parse('timesync sntp', 'no timesync')['time']['protocol'], 'disabled')

    def test_snmp_community_name_is_not_privilege(self):
        doc = self.parse('snmp-server community "manager" operator', 'snmp-server community "operator" manager unrestricted')
        self.assertEqual(doc['snmp']['community_count'], 2)
        self.assertEqual(doc['snmp']['community_privileges'], ['operator', 'manager_unrestricted'])

    def test_profile_and_activate(self):
        doc = self.parse('device-profile name "default-ap-profile"', '   cos 0', '   exit',
                         'activate software-update disable', 'activate provision disable')
        self.assertEqual(doc['device_profiles'], {'default-ap-profile': {'cos': 0}})
        self.assertEqual(doc['activate'], {'software_update_enabled': False, 'provision_enabled': False})
        self.assertEqual(doc['unparsed'], [])

    def test_disable_only_in_interface_context(self):
        doc = self.parse('interface 7', '   disable', '   name "Lab port"', '   exit',
                         'interface 8', '   enable', '   no dhcp-snooping trust', '   exit',
                         'interface 9', '   exit', 'disable')
        self.assertIs(doc['interfaces']['7']['admin_enabled'], False)
        self.assertEqual(doc['interfaces']['7']['name'], 'Lab port')
        self.assertIs(doc['interfaces']['8']['admin_enabled'], True)
        self.assertIs(doc['interfaces']['8']['dhcp_snooping_trust'], False)
        self.assertIsNone(doc['interfaces']['9']['admin_enabled'])
        self.assertEqual([x['text'] for x in doc['unparsed']], ['disable'])

    def test_unknown_profile_setting_is_not_silently_consumed(self):
        doc = self.parse('device-profile name "default-ap-profile"', 'cos 9', 'exit')
        self.assertEqual(doc['unparsed'][0]['context'], 'device_profile')
        self.assertIsNone(doc['device_profiles']['default-ap-profile']['cos'])


    def test_stp_wrapping_after_keyword_and_before_disable(self):
        vids = '5,8,11-13,15-16,93,99-100,150,165,180,250,703-715,721,788,1199'
        expected = [5,8,11,12,13,15,16,93,99,100,150,165,180,250,*range(703,716),721,788,1199]
        for lines in [('spanning-tree vlan '+vids+' disable',),
                      ('spanning-tree vlan '+vids, ' disable'),
                      ('spanning-tree vlan', ' '+vids+' disable'),
                      ('spanning-tree vlan', ' '+vids, ' disable')]:
            doc = self.parse(*lines, 'no tftp client')
            self.assertEqual(doc['spanning_tree']['disabled_vlans'], expected)
            self.assertEqual(doc['parse_stats']['unsupported_statements'], 0)
            self.assertFalse(doc['management']['tftp_client_enabled'])

    def test_stp_wrap_does_not_swallow_other_commands(self):
        doc = self.parse('spanning-tree vlan', 'no tftp client')
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 1)
        self.assertFalse(doc['management']['tftp_client_enabled'])


    def test_port_security_address_limit_preserves_learn_mode(self):
        doc = self.parse(
            'port-security 10 learn-mode limited-continuous',
            'port-security 10 address-limit 4',
            'port-security 23 address-limit 4',
            'port-security 23 learn-mode limited-continuous',
            'port-security 24 learn-mode limited-continuous',
            'port-security 24 address-limit 4',
            'port-security 1 learn-mode limited-continuous',
            'port-security 2 address-limit 2',
        )
        for port in ('10', '23', '24'):
            self.assertEqual(doc['port_security'][port],
                             {'learn_mode': 'limited-continuous', 'address_limit': 4})
        self.assertEqual(doc['port_security']['1'], {'learn_mode': 'limited-continuous'})
        self.assertEqual(doc['port_security']['2'], {'address_limit': 2})
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 0)

    def test_invalid_port_security_address_limit_remains_unsupported(self):
        doc = self.parse('port-security 10 address-limit 0',
                         'port-security 10 address-limit 4 extra',
                         'port-security 10 address-limit invalid')
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 3)
        self.assertEqual(doc['port_security'], {})


    def test_security_options_ranges_and_atomic_rejection(self):
        doc = self.parse('port-security 1-3,5 learn-mode limited address-limit 64 action send-disable',
                         'port-security 6 learn-mode configured mac-address 001122-334455 001122-334466 action send-alarm',
                         'port-security 6 address-limit 2',
                         'no port-security 6 mac-address 001122-334466',
                         'port-security 7 learn-mode static',
                         'port-security 8 learn-mode continuous',
                         'port-security 9 learn-mode port-access',
                         'port-security 10 address-limit 4 unknown-option x')
        for port in ('1', '2', '3', '5'):
            self.assertEqual(doc['port_security'][port], {
                'learn_mode': 'limited-continuous', 'address_limit': 64, 'action': 'send-disable'})
        self.assertEqual(doc['port_security']['6'], {'learn_mode': 'configured',
                         'mac_addresses': ['001122-334455'], 'action': 'send-alarm', 'address_limit': 2})
        self.assertNotIn('10', doc['port_security'])
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 1)

    def test_snooping_arp_and_trust_contexts(self):
        doc = self.parse('dhcp-snooping', 'dhcp-snooping vlan 1-4094',
                         'no dhcp-snooping vlan 4-5', 'dhcp-snooping trust 25-26',
                         'no dhcp-snooping trust 25', 'dhcp-snooping verify mac',
                         'no dhcp-snooping verify mac',
                         'dhcp-snooping option 82 remote-id mgmt-ip untrusted-policy keep',
                         'dhcp-snooping authorized-server 192.0.2.1',
                         'dhcp-snooping rate-limit 250',
                         'dhcp-snooping max-bindings 1-3 20',
                         'dhcp-snooping database file tftp://192.0.2.2/leases delay 60 timeout 120',
                         'arp-protect vlan 77', 'arp-protect trust 26',
                         'arp-protect validate src-mac dest-mac ip', 'no arp-protect validate ip',
                         'interface 1', 'dhcp-snooping max-bindings 10', 'exit',
                         'interface 26', 'exit',
                         'vlan 4', 'dhcp-snooping', 'exit')
        dhcp = doc['dhcp_snooping']
        self.assertIn(4, dhcp['vlans'])
        self.assertNotIn(5, dhcp['vlans'])
        self.assertEqual(dhcp['trusted_ports'], [26])
        self.assertIs(doc['interfaces']['25']['dhcp_snooping_trust'], False)
        self.assertEqual(dhcp['max_bindings'], {'1': 10, '2': 20, '3': 20})
        self.assertEqual(dhcp['option_82_remote_id'], 'mgmt-ip')
        self.assertEqual(dhcp['option_82_untrusted_policy'], 'keep')
        self.assertFalse(dhcp['verify_mac'])
        self.assertEqual(dhcp['database']['delay'], 60)
        self.assertEqual(doc['arp_protect']['trusted_ports'], [26])
        self.assertEqual(doc['arp_protect']['validation'], ['dest-mac', 'src-mac'])
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 0)

    def test_loop_and_stp_settings(self):
        doc = self.parse('loop-protect 1-3', 'loop-protect 4', 'no loop-protect 2',
                         'loop-protect mode vlan', 'loop-protect vlan 10,20',
                         'loop-protect transmit-interval 5', 'loop-protect disable-timer 0',
                         'loop-protect trap loop-detected', 'loop-protect 1 receiver-action recv-disable',
                         'spanning-tree mode mstp', 'spanning-tree 1-2 bpdu-protection',
                         'no spanning-tree 2 bpdu-protection', 'spanning-tree 1 point-to-point-mac auto')
        self.assertEqual(doc['loop_protect']['ports'], [1, 3, 4])
        self.assertEqual(doc['loop_protect']['receiver_actions'], {'1': 'recv-disable'})
        self.assertEqual(doc['spanning_tree']['port_settings']['1'],
                         {'bpdu_protection': True, 'point_to_point_mac': 'auto'})
        self.assertFalse(doc['spanning_tree']['port_settings']['2']['bpdu_protection'])
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 0)

    def test_security_unknown_options_are_not_partially_applied(self):
        doc = self.parse('dhcp-snooping option 82 remote-id mac untrusted-policy unknown',
                         'dhcp-snooping max-bindings 1 8193', 'arp-protect validate bogus',
                         'loop-protect 1 receiver-action unknown', 'loop-protect transmit-interval 11',
                         'port-security 1-3 learn-mode bogus', 'spanning-tree 1 unknown',
                         'dhcp-snooping database file tftp://user:secret@192.0.2.1/leases')
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 8)
        self.assertNotIn('option_82_remote_id', doc['dhcp_snooping'])
        self.assertNotIn('database', doc['dhcp_snooping'])
        self.assertEqual(doc['port_security'], {})
