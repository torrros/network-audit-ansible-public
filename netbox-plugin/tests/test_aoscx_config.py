"""Sanitized synthetic CX fixtures; no real device credentials."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'netbox-plugin/netbox_l2_topology'))
sys.path.insert(0, str(ROOT / 'netbox_l2_sync'))
from parsers.aruba_aoscx import parse_running, vlan_ids
from parsers.config_dispatch import parse_snapshot
from platform_registry import classify, PLATFORMS
from config_schema import validate_normalized
from config_display import build_display
from network_display import membership
from pipeline import sanitize_config

RAW = """Current configuration:
!
!Version AOS-CX PL.10.16.1030
hostname TestCX
user admin group administrators password ciphertext SAMPLE_SECRET
ntp server pool.ntp.org minpoll 4 maxpoll 4 iburst
ntp enable
ssh server vrf default
dhcpv4-snooping
no dhcpv4-snooping option 82
vlan 1,40-42
vlan 121
    dhcpv4-snooping
spanning-tree
interface 1/1/1
    no shutdown
    vlan access 121
    loop-protect
interface 1/1/2
    no shutdown
    vlan trunk native 1
    vlan trunk allowed all
    dhcpv4-snooping trust
interface 1/1/10
    no shutdown
    vlan trunk native 1 tag
    vlan trunk allowed 1,40-41
interface vlan 40
    ip address 192.0.2.10/24
snmp-server community SAMPLE_COMMUNITY
ip route 0.0.0.0/0 192.0.2.1
https-server vrf default
"""


class CXConfigTests(unittest.TestCase):
    def parse(self, raw=RAW):
        return parse_running(raw, inventory_name='TestCX', management_ip='192.0.2.10')

    def test_registry(self):
        p = classify('aruba', 'aruba-aos-cx', 'Aruba AOS-CX', '6000 24G 4F')
        self.assertEqual(p, 'aruba_aoscx')
        self.assertTrue(PLATFORMS[p]['collect_config'])
        self.assertTrue(PLATFORMS[p]['collect_lldp'])
        self.assertTrue(PLATFORMS[p]['vlan_execution'])  # Separate live gate remains off by default.
        self.assertEqual(classify('aruba', 'arubaos-switch', 'ArubaOS-Switch', '2530-24'), 'aruba_aoss')

    def test_explicit_vlan_memberships(self):
        doc = self.parse()
        self.assertEqual(set(doc['vlans']), {'1', '40', '41', '42', '121'})
        self.assertEqual(doc['interfaces']['1/1/1']['untagged_vlan'], 121)
        self.assertEqual(doc['interfaces']['1/1/2']['tagged_vlans'], [40, 41, 42, 121])
        self.assertTrue(doc['interfaces']['1/1/2']['trunk_allowed_all'])
        self.assertEqual(doc['interfaces']['1/1/2']['allowed_vlans'], [])
        self.assertEqual(doc['interfaces']['1/1/10']['tagged_vlans'], [1, 40, 41])
        self.assertIsNone(doc['interfaces']['1/1/10']['untagged_vlan'])
        self.assertEqual(doc['vlans']['121']['untagged_ports'], ['1/1/1'])
        self.assertEqual(doc['vlans']['121']['tagged_ports'], ['1/1/2'])
        self.assertEqual(doc['management']['management_vlan'], 40)
        self.assertEqual(doc['dhcp_snooping']['trusted_ports'], ['1/1/2'])
        self.assertEqual(doc['loop_protect']['ports'], ['1/1/1'])
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 0)

    def test_28_port_synthetic_shape(self):
        config = """Current configuration:
!Version AOS-CX PL.10.16.1030
hostname TestCX
dhcpv4-snooping
no dhcpv4-snooping option 82
vlan 1,210,220,230,240-242,250
vlan 260
    dhcpv4-snooping
vlan 270-271,280
spanning-tree
"""
        for p in range(1, 29):
            config += f"interface 1/1/{p}\n    no shutdown\n"
            if p <= 19:
                config += "    vlan access 260\n    loop-protect\n"
            else:
                config += "    vlan trunk native 1\n    vlan trunk allowed all\n    dhcpv4-snooping trust\n"
        doc = self.parse(config)
        self.assertEqual(len(doc['vlans']), 12)
        self.assertEqual(len(doc['interfaces']), 28)
        self.assertEqual(len(doc['vlans']['260']['untagged_ports']), 19)
        self.assertEqual(len(doc['vlans']['260']['tagged_ports']), 9)
        self.assertEqual(len(doc['vlans']['1']['untagged_ports']), 9)
        self.assertEqual(len(doc['dhcp_snooping']['trusted_ports']), 9)
        self.assertEqual(len(doc['loop_protect']['ports']), 19)
        self.assertEqual(validate_normalized(sanitize_config(doc))['schema_version'], 2)

    def test_1018_observed_commands(self):
        raw = RAW.replace('PL.10.16.1030', 'PL.10.18.0001')
        raw = raw.replace('\nspanning-tree\n', '\nno spanning-tree\n')
        raw = raw.replace('    loop-protect\n', '')
        raw = raw.replace('interface vlan 40\n',
                          'interface vlan 1\n    no ip dhcp\n    no ipv6 dhcp\ninterface vlan 40\n')
        raw = raw.replace('ssh server vrf default\n',
                          'ssh server vrf default\nssh key-exchange-algorithms ecdh-sha2-nistp256\n')
        doc = self.parse(raw)
        self.assertEqual(doc['identity']['firmware'], 'PL.10.18.0001')
        self.assertEqual(doc['vlans']['1']['ip_assignment'], 'none')
        self.assertFalse(doc['spanning_tree']['enabled'])
        self.assertEqual(doc['loop_protect']['ports'], [])
        self.assertEqual(doc['parse_stats']['unsupported_statements'], 1)
        self.assertEqual(validate_normalized(sanitize_config(doc))['schema_version'], 2)
        for version in ('PL.10.19.0001', 'PL.10.13.1000', 'PL.11.00.0001'):
            other = self.parse(raw.replace('PL.10.18.0001', version))
            self.assertEqual(other['identity']['firmware'], version)
            self.assertEqual(other['vlans'], doc['vlans'])
        with self.assertRaises(ValueError):
            self.parse(raw.replace('!Version AOS-CX', '!Version OtherOS'))

    def test_unknown_membership(self):
        doc = self.parse(RAW.replace('    vlan trunk allowed all', '    vlan trunk unsupported 7'))
        self.assertFalse(doc['interfaces']['1/1/2']['membership_known'])
        self.assertEqual(membership(doc, '1/1/2', 121), 'unknown')
        self.assertNotIn('1/1/2', doc['vlans']['121']['tagged_ports'])
        self.assertGreater(doc['parse_stats']['unsupported_statements'], 0)

    def test_schema_and_display(self):
        doc = sanitize_config(self.parse())
        self.assertEqual(validate_normalized(doc), doc)
        self.assertNotIn('SAMPLE_SECRET', json.dumps(doc))
        self.assertNotIn('SAMPLE_COMMUNITY', json.dumps(doc))
        display = build_display(doc)
        self.assertEqual([p['port'] for p in display['ports']], ['1/1/1', '1/1/2', '1/1/10'])
        self.assertEqual(display['ports'][0]['loop'], 'Configured')
        self.assertEqual(membership(doc, '1/1/2', 121), 'tagged')
        self.assertEqual(membership(doc, '1/1/1', 121), 'untagged')
        self.assertEqual(membership(doc, '1/1/10', 121), 'not listed')
        doc['vlans']['121']['tagged_ports'] = [2]
        with self.assertRaises(ValueError):
            validate_normalized(doc)

    def test_ranges_and_identity(self):
        for value in ('0', '4095', '42-40', 'all', '1,'):
            with self.assertRaises(ValueError):
                vlan_ids(value)
        with self.assertRaises(ValueError):
            self.parse(RAW.replace('hostname TestCX', 'hostname Other'))

    def test_dispatch_and_evidence(self):
        capture = {'platform': 'aruba_aoscx', 'inventory_name': 'TestCX',
                   'management_ip': '192.0.2.10', 'netbox_model': '6000 24G 4F',
                   'collected_utc': '2025-01-28T14:00:00Z',
                   'commands': {'show running-config': RAW,
                      'show version': 'AOS-CX\nVersion : PL.10.16.1030',
                      'show system': 'Serial Number : SAMPLE',
                      'show ssh authentication-method': 'SSH publickey authentication : Enabled\nSSH password authentication : Enabled',
                      'show vlan': 'VLAN Name Status Reason Type Interfaces\n' + '\n'.join(f'{v} VLAN{v} up ok static 1/1/2' for v in (1,40,41,42,121)),
                      'show interface brief': 'Port Native Mode Enabled Status\n1/1/1 121 access yes up\n1/1/2 1 trunk yes up\n1/1/10 1 trunk yes down\n1/1/11 1 access yes down'}}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'capture.json'
            p.write_text(json.dumps(capture))
            doc = parse_snapshot(p)
            self.assertEqual(doc['metadata']['raw_sha256'], hashlib.sha256(RAW.encode()).hexdigest())
            self.assertFalse(doc['interfaces']['1/1/11']['membership_known'])
            self.assertEqual(doc['management']['ssh_login'], 'public-key + password')
            self.assertEqual(validate_normalized(sanitize_config(doc))['schema_version'], 2)
            # Unknown releases are accepted only when evidence is consistent.
            capture['commands']['show version'] = 'AOS-CX\nVersion : PL.11.00.0001'
            p.write_text(json.dumps(capture))
            with self.assertRaises(ValueError):
                parse_snapshot(p)
            capture['commands']['show running-config'] = RAW.replace('PL.10.16.1030', 'PL.11.00.0001')
            p.write_text(json.dumps(capture))
            self.assertEqual(parse_snapshot(p)['identity']['firmware'], 'PL.11.00.0001')
            capture['commands']['show version'] = 'OtherOS\nVersion : PL.11.00.0001'
            p.write_text(json.dumps(capture))
            with self.assertRaises(ValueError):
                parse_snapshot(p)
            capture['commands']['show version'] = 'AOS-CX\nVersion : PL.11.00.0001'
            capture['commands']['show vlan'] += '\n999 VLAN999 up ok static 1/1/2'
            p.write_text(json.dumps(capture))
            with self.assertRaises(ValueError):
                parse_snapshot(p)


if __name__ == '__main__':
    unittest.main()
