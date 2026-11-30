import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'netbox_l2_topology' / 'config_schema.py'
spec = importlib.util.spec_from_file_location('config_schema', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ConfigSchemaTests(unittest.TestCase):
    def valid(self):
        return {'schema_version': 1, 'platform': 'aruba_aoss', 'identity': {'hostname': 'test'},
                'vlans': {'40': {'tagged_ports': [25]}},
                'interfaces': {'25': {'untagged_vlan': None, 'tagged_vlans': [40]}}}

    def test_valid(self):
        self.assertEqual(module.validate_normalized(self.valid())['platform'], 'aruba_aoss')

    def test_nested_secret(self):
        doc = self.valid()
        doc['vlans']['40']['secret'] = 'fake'
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)

    def test_bad_type(self):
        doc = self.valid()
        doc['interfaces']['25']['tagged_vlans'] = ['40']
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)

    def test_missing_vlan(self):
        doc = self.valid()
        doc['vlans'] = {}
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)

    def test_profile_and_port_extension(self):
        doc = self.valid()
        doc['device_profiles'] = {'default-ap-profile': {'cos': 0}}
        doc['activate'] = {'software_update_enabled': False, 'provision_enabled': False}
        doc['interfaces']['25']['admin_enabled'] = False
        doc['interfaces']['25']['name'] = 'Lab'
        self.assertEqual(module.validate_normalized(doc), doc)
        doc['device_profiles']['default-ap-profile']['cos'] = 8
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)


    def test_optional_port_security_address_limit(self):
        doc = self.valid()
        doc['port_security'] = {'10': {'learn_mode': 'limited-continuous', 'address_limit': 4},
                                '11': {'learn_mode': 'limited-continuous'}}
        self.assertEqual(module.validate_normalized(doc), doc)
        for invalid in ('4', True, 0, -1):
            doc['port_security']['10']['address_limit'] = invalid
            with self.assertRaises(ValueError):
                module.validate_normalized(doc)


    def test_extended_security_fields_and_rejection(self):
        doc = self.valid()
        doc.update(dhcp_snooping={'verify_mac': False, 'option_82_remote_id': 'mac',
                   'max_bindings': {'1': 20}, 'database': {'file': 'tftp://192.0.2.1/leases', 'delay': 60}},
                   arp_protect={'validation': ['src-mac', 'ip']},
                   loop_protect={'mode': 'port', 'receiver_actions': {'1': 'send-disable'}},
                   spanning_tree={'mode': 'mstp', 'port_settings': {'1': {'bpdu_protection': True}}},
                   port_security={'1': {'learn_mode': 'configured', 'address_limit': 2,
                                        'mac_addresses': ['001122-334455'], 'action': 'send-alarm'}})
        self.assertEqual(module.validate_normalized(doc), doc)
        doc['dhcp_snooping']['max_bindings']['1'] = 8193
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)
        doc['dhcp_snooping']['max_bindings']['1'] = 20
        doc['port_security']['1']['mac_addresses'] = ['not-a-mac']
        with self.assertRaises(ValueError):
            module.validate_normalized(doc)
