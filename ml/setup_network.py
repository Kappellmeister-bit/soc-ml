#!/usr/bin/env python3
from getpass import getpass
from opensearchpy import OpenSearch
from network_workflow import FEATURE_INDEX, PREDICTION_INDEX, FEATURES

def main():
    c=OpenSearch(hosts=[{'host':'127.0.0.1','port':9200}],http_auth=('admin',getpass('Пароль admin Indexer: ')),use_ssl=True,verify_certs=True,ca_certs='/etc/soc-ml/root-ca.pem')
    props={k:{'type':'keyword'} for k in ('wazuh_index','wazuh_doc_id','wazuh_alert_id','agent_id','agent_name','source_ip','destination_ip','rule_id','event_type','feature_version','origin','batch_id','window_id')}
    props.update(timestamp={'type':'date'},features={'type':'object','dynamic':'strict','properties':{k:{'type':'double'} for k in FEATURES}})
    if not c.indices.exists(index=FEATURE_INDEX): c.indices.create(index=FEATURE_INDEX,body={'settings':{'number_of_shards':1,'number_of_replicas':0},'mappings':{'dynamic':'strict','properties':props}})
    else:
        current=c.indices.get_mapping(index=FEATURE_INDEX)[FEATURE_INDEX]['mappings']; assert current['dynamic']=='strict' and current['properties']==props, 'Несовместимая схема'
    c.indices.put_mapping(index=PREDICTION_INDEX,body={'properties':{'event_type':{'type':'keyword'}}})
    scroll=['indices:data/read/scroll','indices:data/read/scroll/clear']
    role='socml-network-v1-worker'
    c.transport.perform_request('PUT',f'/_plugins/_security/api/roles/{role}',body={'cluster_permissions':scroll,'index_permissions':[{'index_patterns':[FEATURE_INDEX],'allowed_actions':['read','index',*scroll]}],'tenant_permissions':[]})
    c.transport.perform_request('PUT',f'/_plugins/_security/api/rolesmapping/{role}',body={'users':['socml-worker'],'backend_roles':[],'hosts':[]})
    print('OK:',FEATURE_INDEX,'mapping прогнозов и роль worker'); c.close()
if __name__=='__main__': main()
