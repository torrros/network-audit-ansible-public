import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / 'netbox_l2_sync'))
from netbox_sync import _physical_port, _ip, _reconcile_link

class StubAPI:
    def __init__(self, records):
        self.records = records
        self.counts = {'create':0,'update':0,'unchanged':0,'locked':0}
        self.apply = True
        self.patches=[]
    def one(self, path, params):
        return self.records.get(params['link_key'])
    def req(self, path, method='GET', payload=None, params=None):
        self.patches.append((path, method, payload))
        return {'id': 5, **payload}
    def upsert(self, *args, **kwargs):
        raise AssertionError('Unexpected create')

class Tests(unittest.TestCase):
    def test_cisco_alias_uses_description(self):
        row={'port_type':'interface-alias','remote_port_id':'DownLink_to_192(U4kGOp1)_Gi0/2', 'port_description':'GigabitEthernet1/0/21'}
        self.assertEqual(_physical_port(row, 'cisco'), 'GigabitEthernet1/0/21')
    def test_cisco_short(self):
        self.assertEqual(_physical_port({'port_type':'local','remote_port_id':'Gi1/0/7'},'cisco'), 'GigabitEthernet1/0/7')
    def test_cx(self):
        self.assertEqual(_physical_port({'port_type':'interface-name','remote_port_id':'1/1/23'},'aruba_cx'), '1/1/23')
    def test_untrusted_alias_refused(self):
        self.assertIsNone(_physical_port({'port_type':'interface-alias','remote_port_id':'DownLink_to_192'},'cisco'))
    def test_migrate_in_place(self):
        api=StubAPI({'old':{'id':5,'link_key':'old','remote_endpoint':1,'remote_interface':None,'manual_lock':False,'allow_automation':False}})
        result=_reconcile_link(api,'new','old',{'link_key':'new','local_interface':10,'remote_interface':20,'remote_endpoint':None,'remote_port':'','status':'candidate'})
        self.assertEqual(api.counts['update'],1)
        self.assertEqual(len(api.patches),1)
        self.assertEqual(api.patches[0][0],'plugins/l2-topology/links/5/')
        self.assertIsNone(api.patches[0][2]['remote_endpoint'])
    def test_lock_preserved(self):
        api=StubAPI({'old':{'id':5,'link_key':'old','manual_lock':True}})
        _reconcile_link(api,'new','old',{'link_key':'new','remote_interface':20})
        self.assertEqual(api.counts['locked'],1)
        self.assertEqual(api.patches,[])
    def test_duplicate_refused(self):
        api=StubAPI({'old':{'id':5},'new':{'id':6}})
        with self.assertRaises(ValueError):
            _reconcile_link(api,'new','old',{})
    def test_ip(self):
        self.assertEqual(_ip('198.51.100.11/24'),'198.51.100.11')

if __name__=='__main__':unittest.main()
