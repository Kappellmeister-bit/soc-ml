#!/usr/bin/env python3
# Обработка сетевых предупреждений и управление моделями
import argparse
import copy
import csv
import fcntl
import hashlib
import json
import math
import re
from pathlib import Path
from contextlib import contextmanager

import joblib
import numpy as np
from opensearchpy import ConflictError, helpers
import ssh_model as m
import ssh_inference as inf
import ssh_review_verify as verify

BASE = Path('/var/lib/soc-ml/network-model-staging')
FEATURE_INDEX = 'soc-ml-network-features-v1'
PREDICTION_INDEX = inf.PREDICTION_INDEX
RUNTIME_INDEX = 'soc-ml-runtime-v1'
LABEL_INDEX = 'soc-ml-labels-v1'
RULES = {'port_scan': '100510', 'dos': '100511'}
SCHEMA = 'flow-window-v1'
FEATURES = ('n','ports','packets','bytes','fwd','bwd','syn','rst','ack','no_reply','short','tcp','duration')
DATA_HASH = {'port_scan':'8649d330fb99533c261ccec793aae4e8e89caeee066058593f750b69b6cd747b',
             'dos':'b91057feecaeada7c9ff4c38bcda8ddc945499cc0f8c1ae28b0814ef9628a749'}


def require(ok, message):
    m.require(ok, message)


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def vector(raw):
    require(isinstance(raw, dict) and set(raw) == set(FEATURES), 'Неверная схема сетевого вектора')
    require(not any(isinstance(v, bool) for v in raw.values()), 'Недопустимый тип признака')
    values = {k:float(raw[k]) for k in FEATURES}
    require(all(math.isfinite(v) and v >= 0 for v in values.values()), 'Недопустимое значение признака')
    require(all(values[k] <= 1 for k in ('no_reply','short','tcp')), 'Недопустимая доля')
    return values


def matrix(rows):
    return np.array([[r[k] for k in FEATURES] for r in rows], dtype=np.float64)


def feature(hit):
    a = hit['_source']; d = a['data']['socml']; cat = d['category']
    require(cat in RULES and str(a['rule']['id']) == RULES[cat], 'Категория не совпадает с правилом')
    require(d['schema'] == SCHEMA and d['origin'] == 'cicids_replay', 'Источник не поддерживается')
    require(re.fullmatch(r'[0-9a-f]{64}', d['window_id']), 'Некорректный window_id')
    require(a['agent']['name'] == 'soc-lab-01', 'Неизвестный агент')
    values = vector(d['features'])
    require(values['ports'] >= 5 if cat == 'port_scan' else values['n'] >= 2 or values['packets'] >= 84, 'Условие предупреждения не выполнено')
    record = {'timestamp':a['timestamp'], 'wazuh_index':hit['_index'], 'wazuh_doc_id':hit['_id'],
              'wazuh_alert_id':str(a.get('id','')), 'agent_id':str(a['agent']['id']), 'agent_name':a['agent']['name'],
              'source_ip':d['src_ip'], 'destination_ip':d['dst_ip'], 'rule_id':RULES[cat],
              'event_type':cat+'_alert', 'feature_version':SCHEMA,'origin':d['origin'],
              'batch_id':d['batch_id'],'window_id':d['window_id'], 'features':values}
    return digest(hit['_index']+'|'+hit['_id']+'|'+SCHEMA), record


def scan(client,index,filters):
    yield from helpers.scan(client,index=index,query={'query':{'bool':{'filter':filters}}},size=200,scroll='2m',clear_scroll=True,request_timeout=60)


def create(client,index,key,record):
    try:
        client.index(index=index,id=key,body=record,op_type='create',refresh='wait_for')
        return True
    except ConflictError:
        return False


def load(cat, version):
    require(re.fullmatch(r'v\d{4}',str(version)), 'Некорректная версия')
    store=BASE/cat
    meta=m.json_read(m.meta_path(store,version))
    require(meta['version']==version and meta['event_type']==cat+'_alert' and meta['feature_version']==SCHEMA and tuple(meta['feature_names'])==FEATURES, 'Несовместимая модель')
    payload=joblib.load(m.model_path(store,version))
    require(tuple(payload['feature_names'])==FEATURES and float(payload['threshold'])==float(meta['threshold']) and 0<float(payload['threshold'])<1, 'Несовместимый артефакт')
    require(tuple(payload['model'].classes_)==(0,1) and payload['scaler'].n_features_in_==len(FEATURES),'Несовместимый классификатор')
    return payload,meta


def active(cat):
    version=m.active_state(BASE/cat)['active_version']
    if not version: return None
    payload,meta=load(cat,version)
    require(meta['approved'] is True,'Активная модель не одобрена')
    return version,payload,meta


@contextmanager
def lock(cat):
    with (BASE/cat/'network.lock').open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield


def promote(cat,version):
    with lock(cat):
        state=m.active_state(BASE/cat)
        _,meta=load(cat,version)
        require(meta['approved'] is True,'Кандидат отклонён')
        if version==state['active_version']: return
        require(meta['previous_version']==state['active_version'],'Кандидат основан на другой версии')
        m.write_active(BASE/cat,version,list(dict.fromkeys(state['history']+[version])))
        print(cat,version,'ACTIVE')


def rollback(cat,version):
    with lock(cat):
        state=m.active_state(BASE/cat)
        _,meta=load(cat,version)
        require(version in state['history'] and meta['approved'] is True,'Откат только к одобренной активировавшейся версии')
        m.write_active(BASE/cat,version,state['history'])


def cycle(client,cat):
    with lock(cat):
        loaded=active(cat)
        # Снимаем устаревший статус до обработки
        runtime=cat+'-flow-v1'
        client.index(index=RUNTIME_INDEX,id=runtime,body={'timestamp':inf.utcnow(),'mode':'unavailable','model_version':'','feature_version':SCHEMA},refresh='wait_for')
        if not loaded: return
        version,payload,_=loaded
        total=new=written=invalid=0
        for hit in scan(client,'wazuh-alerts-*',[{'term':{'rule.id':RULES[cat]}},{'range':{'timestamp':{'gte':'now-30d'}}}]):
            try:
                key,row=feature(hit)
            except (ValueError,TypeError,KeyError,AttributeError) as exc:
                print('Пропущено',hit['_id'],str(exc)); invalid+=1; continue
            total+=1
            if not client.exists(index=FEATURE_INDEX,id=key):
                new+=create(client,FEATURE_INDEX,key,row)
            pred_id=digest(cat+'|'+version+'|'+key)
            if client.exists(index=PREDICTION_INDEX,id=pred_id): continue
            prob=round(float(payload['model'].predict_proba(payload['scaler'].transform(matrix([row['features']])))[0,1]),6)
            require(math.isfinite(prob) and 0<=prob<=1,'Некорректный прогноз')
            threshold=float(payload['threshold'])
            record={k:row[k] for k in ('wazuh_index','wazuh_doc_id','wazuh_alert_id','agent_name','source_ip','feature_version','event_type')}
            record.update(timestamp=inf.utcnow(),feature_doc_id=key,feature_index=FEATURE_INDEX,model_version=version,attack_probability=prob,predicted_attack=prob>=threshold,threshold=threshold)
            written+=create(client,PREDICTION_INDEX,pred_id,record)
        client.index(index=RUNTIME_INDEX,id=runtime,body={'timestamp':inf.utcnow(),'mode':'approved','model_version':version,'feature_version':SCHEMA},refresh='wait_for')
        print(json.dumps(dict(category=cat,model=version,alerts=total,new_features=new,predictions=written,invalid=invalid),ensure_ascii=False))


def dataset(cat,meta):
    path=BASE.parent/'network-data'/f'{cat}.csv'
    require(m.file_digest(path)==DATA_HASH[cat]==meta['dataset_sha256'],'Изменена исходная выборка')
    with path.open(newline='') as f: return {r['window_id']:r for r in csv.DictReader(f)}


def match_data(row,ref):
    return (row['source_ip']==ref['Src IP'] and row['destination_ip']==ref['Dst IP'] and
            all(math.isclose(row['features'][k],float(ref[k]),rel_tol=1e-12,abs_tol=5.1e-7) for k in FEATURES))


def latest_label(client,alert):
    hits=client.search(index=LABEL_INDEX,body={'size':1,'query':{'term':{'wazuh_doc_id':alert}},'sort':[{'created_at':'desc'},{'label_event_id':'desc'}]})['hits']['hits']
    return hits[0]['_source'] if hits else None


def confirm(client,cat,batch,write):
    _,meta=load(cat,'v0001'); data=dataset(cat,meta)
    count=0
    for hit in scan(client,FEATURE_INDEX,[{'term':{'event_type':cat+'_alert'}},{'term':{'batch_id':batch}}]):
        f=hit['_source']; ref=data.get(f['window_id']); aid=f['wazuh_doc_id']
        require(ref and match_data(f,ref),'Не совпадает с исходным датасетом')
        try: review=verify.latest_review(client,aid)
        except ValueError: continue
        verdict='tp' if ref['label']=='1' else 'fp'
        if review.get('origin')!='portal' or review.get('verdict')!=verdict or review.get('wazuh_index')!=f['wazuh_index']: continue
        eligible=ref['split'] in ('update_1','update_2','update_3')
        rid=review['review_event_id']; lid='net-'+digest(rid+'|'+aid)[:40]
        label={'label_event_id':lid,'review_event_id':rid,'wazuh_doc_id':aid,'wazuh_index':f['wazuh_index'],'wazuh_alert_id':f['wazuh_alert_id'],'feature_doc_id':hit['_id'],'rule_id':RULES[cat],'agent_id':f['agent_id'],'source_ip':f['source_ip'],'verdict':verdict,'source_type':'controlled_attack' if verdict=='tp' else 'controlled_benign','evidence':f"CICIDS2017 Improved; {cat}; {ref['split']}; {f['window_id']}",'verified_by':'Оператор лабораторного стенда','training_status':'verified','training_eligible':eligible,'evaluation_eligible':False,'created_at':m.now_utc()}
        require(verify.latest_review(client,aid)['review_event_id']==rid,'Решение изменилось')
        if write: create(client,LABEL_INDEX,lid,label)
        print(cat,aid,verdict,'training_eligible='+str(eligible)); count+=1
    print('Подтверждено/доступно:',count)


def feedback(client,cat,write):
    with lock(cat):
        loaded=active(cat)
        if not loaded: return
        current,payload,meta=loaded; data=dataset(cat,meta); store=BASE/cat
        seen=set(meta['trained_id_hashes']); groups=set(meta['trained_groups'])|set(meta['validation_groups'])
        rows={}
        for hit in scan(client,FEATURE_INDEX,[{'term':{'event_type':cat+'_alert'}}]):
            f=hit['_source']; wid=f['window_id']; ref=data.get(wid)
            if not ref or ref['split'] not in ('update_1','update_2','update_3') or m.id_digest(wid) in seen: continue
            group=ref['source_file']+'|'+ref['block']
            if group in groups: continue
            label=latest_label(client,f['wazuh_doc_id'])
            if not label or label.get('training_eligible') is not True or label.get('training_status')!='verified': continue
            try: review=verify.latest_review(client,f['wazuh_doc_id'])
            except ValueError: continue
            verdict='tp' if ref['label']=='1' else 'fp'
            if not (review['review_event_id']==label.get('review_event_id') and review.get('origin')=='portal' and review.get('verdict')==label.get('verdict')==verdict and label.get('source_type')==('controlled_attack' if verdict=='tp' else 'controlled_benign') and label.get('feature_doc_id')==hit['_id'] and label.get('wazuh_index')==f['wazuh_index'] and match_data(f,ref)): continue
            rows.setdefault(wid,(f,ref,label,review))
        if not rows: print(cat,'Нет новых подтверждённых меток'); return
        ids=sorted(rows); fingerprint=digest(json.dumps([(wid,rows[wid][2]['label_event_id']) for wid in ids]))
        for path in sorted((store/'versions').glob('v*.json')):
            record=m.json_read(path)
            if record.get('previous_version')==current and record.get('kind')=='incremental':
                if record.get('feedback_sha256')==fingerprint: print(cat,'Кандидат уже создан',record['version']); return
                if record.get('approved'): print(cat,'Ожидает активации',record['version']); return
        print(cat,'Новые примеры:',len(ids))
        if not write: return
        vals=[r for r in data.values() if r['split']=='validation']
        Xv=matrix([vector({k:r[k] for k in FEATURES}) for r in vals]); yv=np.array([int(r['label']) for r in vals])
        X=matrix([rows[i][0]['features'] for i in ids]); y=np.array([int(rows[i][1]['label']) for i in ids])
        for i in ids:
            f,_,label,review=rows[i]
            require(latest_label(client,f['wazuh_doc_id'])['label_event_id']==label['label_event_id'] and verify.latest_review(client,f['wazuh_doc_id'])['review_event_id']==review['review_event_id'],'Метки изменились')
        model=copy.deepcopy(payload['model']); scaler=payload['scaler']; threshold=payload['threshold']
        model.partial_fit(scaler.transform(X),y,sample_weight=m.weights_for(y,meta['weights']))
        before=m.quality(payload['model'],scaler,Xv,yv,threshold); after=m.quality(model,scaler,Xv,yv,threshold)
        approved=m.approved_quality(after) and after['fn']<=before['fn'] and after['fp']<=before['fp']
        version=m.next_version(store)
        new={**meta,'version':version,'previous_version':current,'kind':'incremental','created_at':m.now_utc(),'approved':approved,'metrics':after,'baseline_metrics':before,'feedback_sha256':fingerprint,'feedback_examples':len(ids),'training_examples':meta['training_examples']+len(ids),'trained_id_hashes':sorted(seen|{m.id_digest(i) for i in ids}),'trained_groups':sorted(set(meta['trained_groups'])|{rows[i][1]['source_file']+'|'+rows[i][1]['block'] for i in ids}),'feedback_lineage':[{'window_id':i,'label_event_id':rows[i][2]['label_event_id'],'review_event_id':rows[i][3]['review_event_id']} for i in ids]}
        m.save_version(store,version,{**payload,'model':model},new)
        m.summarize(cat+' '+version,after); print('PASS' if approved else 'FAIL','Активная:',current)


def main():
    p=argparse.ArgumentParser(); p.add_argument('command',choices=['cycle','feedback','confirm','promote','rollback','status']); p.add_argument('--category',choices=list(RULES)); p.add_argument('--version'); p.add_argument('--batch'); p.add_argument('--write',action='store_true'); a=p.parse_args()
    cats=[a.category] if a.category else list(RULES)
    if a.command in ('promote','rollback','status'):
        for cat in cats:
            if a.command=='status':
                state=m.active_state(BASE/cat)
                print(cat,'Активная версия:',state['active_version'])
                for path in sorted((BASE/cat/'versions').glob('v*.json')):
                    meta=m.json_read(path); print(' ',meta['version'],meta['kind'],'PASS' if meta['approved'] else 'FAIL','FN=',meta['metrics']['fn'],'FP=',meta['metrics']['fp'])
                continue
            require(a.version and a.category,'Укажите категорию и версию'); (promote if a.command=='promote' else rollback)(cat,a.version)
        return
    if a.command=='confirm':
        from getpass import getpass
        from opensearchpy import OpenSearch
        require(a.batch,'Укажите batch'); client=OpenSearch(hosts=[{'host':'127.0.0.1','port':9200}],http_auth=('admin',getpass('Пароль admin Indexer: ')),use_ssl=True,verify_certs=True,ca_certs='/etc/soc-ml/root-ca.pem')
    else: client=inf.indexer()
    errors=[]
    try:
        for cat in cats:
            try:
                if a.command=='cycle': cycle(client,cat)
                elif a.command=='feedback': feedback(client,cat,a.write)
                else: confirm(client,cat,a.batch,a.write)
            except Exception as exc:
                print(cat,'Ошибка:',exc); errors.append(cat)
    finally: client.close()
    if errors: raise SystemExit(2)


if __name__=='__main__': main()
