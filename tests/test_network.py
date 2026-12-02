# Проверки сетевой интеграции без обучения моделей
import importlib.util
import json
import sys
import types
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'ml'))
try:
    import opensearchpy
except ImportError:
    fake=types.ModuleType('opensearchpy'); fake.OpenSearch=object
    fake.ConflictError=type('ConflictError',(Exception,),{}); fake.helpers=types.SimpleNamespace(scan=None)
    sys.modules['opensearchpy']=fake
import network_workflow as n
spec=importlib.util.spec_from_file_location('portal_repo',ROOT/'portal/app/wazuh_repository.py')
p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)


def alert(category='port_scan',key='test',src=None):
    row = {'schema': n.SCHEMA, 'origin': 'cicids_replay', 'category': category,
           'batch_id': 'unit-test', 'window_id': 'a' * 64,
           'src_ip': '192.0.2.1', 'dst_ip': '192.0.2.2',
           'features': dict(zip(n.FEATURES, ('5','5','100','5000','60','40','5','0','40','0.2','0.4','1','10000')))}
    if src is not None: row.update(src)
    return {'_id':key,'_index':'wazuh-alerts-4.x-test','_source':{'timestamp':'2026-12-02T18:00:00Z','id':'123','agent':{'id':'001','name':'soc-lab-01'},'rule':{'id':n.RULES[category]},'data':{'socml':row}}}

class Client:
    def __init__(self): self.docs={}
    def index(self,index,id,body,**kwargs): self.docs[index,id]=body
    def exists(self,index,id): return (index,id) in self.docs

class Network(unittest.TestCase):
    def test_feature_valid(self):
        key,row=n.feature(alert())
        self.assertEqual(len(key),64); self.assertEqual(tuple(row['features']),n.FEATURES)
        self.assertNotIn('label',row)
    def test_invalid_category(self):
        h=alert(); h['_source']['rule']['id']='100511'
        with self.assertRaises(ValueError): n.feature(h)
    def test_invalid_schema(self):
        with self.assertRaises(ValueError): n.feature(alert(src={'schema':'v3'}))
    def test_invalid_value(self):
        h=alert();h['_source']['data']['socml']['features']['tcp']='nan'
        with self.assertRaises(ValueError): n.feature(h)
    def test_prediction_idempotent(self):
        c=Client(); model=types.SimpleNamespace(predict_proba=lambda x:np.array([[.9,.1]])); scaler=types.SimpleNamespace(transform=lambda x:x)
        payload={'model':model,'scaler':scaler,'threshold':.2}
        with patch.object(n,'lock',return_value=nullcontext()),patch.object(n,'active',return_value=('v0001',payload,{})),patch.object(n,'scan',return_value=[alert()]):
            n.cycle(c,'port_scan'); n.cycle(c,'port_scan')
        self.assertEqual(len(c.docs),3)
        pr=next(v for (i,k),v in c.docs.items() if i==n.PREDICTION_INDEX)
        self.assertEqual(pr['event_type'],'port_scan_alert'); self.assertEqual(pr['attack_probability'],.1); self.assertFalse(pr['predicted_attack'])
    def test_test_data_not_training(self):
        c=Client(); key,f=n.feature(alert()); ref={'split':'test','label':'1'}
        with patch.object(n,'load',return_value=({},{})),patch.object(n,'dataset',return_value={f['window_id']:ref}),patch.object(n,'scan',return_value=[{'_id':key,'_source':f}]),patch.object(n,'match_data',return_value=True),patch.object(n.verify,'latest_review',return_value={'origin':'portal','verdict':'tp','wazuh_index':f['wazuh_index'],'review_event_id':'r'}):
            n.confirm(c,'port_scan','test',True)
        label=next(iter(c.docs.values())); self.assertFalse(label['training_eligible'])
    def test_feedback_never_reads_test_label(self):
        key,f=n.feature(alert()); ref={'split':'test'}
        with patch.object(n,'lock',return_value=nullcontext()),patch.object(n,'active',return_value=('v0001',{}, {'trained_id_hashes':[],'trained_groups':[],'validation_groups':[]})),patch.object(n,'dataset',return_value={f['window_id']:ref}),patch.object(n,'scan',return_value=[{'_id':key,'_source':f}]),patch.object(n,'latest_label') as latest:
            n.feedback(Client(),'port_scan',True); latest.assert_not_called()
    def test_portal_category_isolation(self):
        repo=p.WazuhRepository.__new__(p.WazuhRepository)
        hits=[alert('port_scan','scan'),alert('dos','dos')]
        repo._runtime_state=lambda cat: {'mode':'approved','model_version':'v0001' if cat=='port_scan' else 'v0002'}
        calls=[]
        def preds(ids,version,cat):
            calls.append((ids,version,cat));return {ids[0]:{'wazuh_index':hits[0]['_index'],'model_version':version,'attack_probability':.2}}
        repo._get_predictions=preds
        result=repo._adapt_hits(hits,{},{});self.assertEqual(calls,[(['scan'],'v0001','port_scan'),(['dos'],'v0002','dos')]);self.assertEqual(result[1]['prediction']['model_version'],'v0002')
    def test_portal_filters_schema(self):
        repo=p.WazuhRepository.__new__(p.WazuhRepository);queries=[]
        def req(*a,**kw):
            queries.append(kw['body']);return {'hits':{'hits':[{'_source':{'wazuh_doc_id':'a','model_version':'v0001','feature_version':'v3','event_type':'ssh_bruteforce_alert','predicted_attack':True,'attack_probability':.5,'threshold':.2}}]}}
        repo._request=req; self.assertEqual(repo._get_predictions(['a'],'v0001','dos'),{})
        self.assertIn({'term':{'event_type':'dos_alert'}},queries[0]['query']['bool']['filter'])

if __name__=='__main__': unittest.main()
