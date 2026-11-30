#!/usr/bin/env python3
"""Импорт синтетических SSH-событий в существующий индекс Wazuh на лабораторном стенде."""
import argparse
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path
import re

AGENT = 'synthetic-ssh-lab'
REGISTRY = Path('/etc/soc-ml/ssh-source-registry.json')


def read_lines(path):
    with path.open(encoding='utf-8') as fp:
        return [json.loads(line) for line in fp if line.strip()]


def stamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)


def iso(value):
    return value.isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')


def prepare(data, index, run, per_class, now, *, split="update_1", age_seconds=600):
    if split not in ("update_1", "update_2", "update_3") or not 0 <= age_seconds <= 3600:
        raise ValueError("Invalid update split or event age")
    if not re.fullmatch(r'wazuh-alerts-[A-Za-z0-9._-]+', index) or not re.fullmatch(r'[a-z0-9-]{1,40}', run):
        raise ValueError('Specify a concrete Wazuh alert index and a simple unique run name')
    targets = {}
    for row in read_lines(data/'manifest.jsonl'):
        if row['split'] != split:
            continue
        if row['label_source'] != 'synthetic_scenario':
            raise ValueError('Expected synthetic provenance')
        group = row['dataset_group']
        if group not in targets or row['timestamp'] > targets[group]['timestamp']:
            targets[group] = row
    chosen = []
    for label in (0, 1):
        rows = sorted((r for r in targets.values() if r['label'] == label), key=lambda r:r['dataset_group'])
        if len(rows) < per_class:
            raise ValueError(f'Not enough distinct groups with label {label}')
        chosen.extend(rows[:per_class])
    events_by_group = {}
    for hit in read_lines(data/'events.jsonl'):
        src = hit['_source']
        group = src['agent']['id']+'|'+src['data']['srcip']
        if group in targets:
            events_by_group.setdefault(group, []).append(hit)
    actions, manifest, sources = [], [], set()
    for i, row in enumerate(chosen):
        original = stamp(row['timestamp'])
        current = now - timedelta(seconds=age_seconds+i)
        group = row['dataset_group']
        sources.add(tuple(group.split('|', 1)))
        found = False
        for hit in events_by_group[group]:
            src = copy.deepcopy(hit['_source'])
            at = stamp(src['timestamp'])
            if not original-timedelta(days=7, seconds=120) <= at <= original:
                continue
            if src.get('synthetic') is not True or src['agent']['name'] != AGENT:
                raise ValueError('Refusing to import non-synthetic source')
            new_id = 'socml-syn-'+run+'-'+hit['_id']
            src['timestamp'] = iso(current + (at-original))
            src['id'] = new_id
            # Маркировка синтетики без изменения схемы Wazuh.
            src.pop('synthetic')
            src['rule']['description'] = '[SYNTHETIC SOC-ML '+run+'] SSH rule '+str(src['rule']['id'])
            actions.append({'_op_type':'create', '_index':index, '_id':new_id, '_source':src})
            if hit['_id'] == row['wazuh_doc_id']:
                found = True
                fid = hashlib.sha256(f"ssh-{row['rule_id']}-v3|{index}|{new_id}".encode()).hexdigest()
                manifest.append({**row, 'original_wazuh_doc_id':row['wazuh_doc_id'],
                                 'original_feature_doc_id':row['feature_doc_id'],
                                 'wazuh_doc_id':new_id, 'wazuh_index':index,
                                 'feature_doc_id':fid, 'timestamp':iso(current)})
        if not found:
            raise ValueError('Target not found: '+row['wazuh_doc_id'])
    if len({a['_id'] for a in actions}) != len(actions):
        raise ValueError('Duplicate document ID in import')
    registry = json.loads((data/'source_registry.json').read_text())['sources']
    return actions, manifest, [r for r in registry if (r['agent_id'],r['source_ip']) in sources]


def connect(user):
    from opensearchpy import OpenSearch
    return OpenSearch(hosts=[{'host':'127.0.0.1','port':9200}],
                      http_auth=(user,getpass('Indexer password: ')), use_ssl=True,
                      verify_certs=True, ca_certs='/etc/soc-ml/root-ca.pem',
                      ssl_assert_hostname=False, timeout=60)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--index',required=True)
    p.add_argument('--run',default='pilot-u1')
    p.add_argument('--per-class',type=int,default=5)
    p.add_argument('--split', choices=('update_1','update_2','update_3'), default='update_1')
    p.add_argument('--age-seconds', type=int, default=600, help='Возраст новейшего предупреждения в секундах; 0 для проверки Auto FP')
    p.add_argument('--user',default='admin')
    p.add_argument('--write',action='store_true')
    a=p.parse_args()
    if not 1<=a.per_class<=25:
        p.error('--per-class must be 1..25')
    actions, manifest, rows=prepare(a.data,a.index,a.run,a.per_class,datetime.now(timezone.utc), split=a.split, age_seconds=a.age_seconds)
    print(json.dumps({'index':a.index,'source_documents':len(actions),'target_alerts':len(manifest),
                      'registry_rows':len(rows),'write':a.write},indent=2))
    a.out.mkdir(mode=0o700,parents=True,exist_ok=False)
    write_json(a.out/'manifest.json',manifest)
    write_json(a.out/'document_ids.json',[{'index':x['_index'],'id':x['_id']} for x in actions])
    if not a.write:
        print('Preview only; nothing sent to Indexer. Use a new --out for --write.')
        return
    from opensearchpy import helpers
    client=connect(a.user)
    try:
        if not client.indices.exists(index=a.index):
            raise ValueError('Target index does not exist; no index will be created')
        # Запрет повторного импорта групп источников.
        ips=sorted({r['dataset_group'].split('|',1)[1] for r in manifest})
        agent_ids=sorted({r['dataset_group'].split('|',1)[0] for r in manifest})
        old=client.count(index='wazuh-alerts-*',body={'query':{'bool':{'filter':[
            {'terms':{'agent.id':agent_ids}},{'terms':{'data.srcip':ips}}]}}})['count']
        if old:
            raise ValueError(f'{old} previous source documents for selected groups; stop to avoid contamination')
        previous=REGISTRY.read_bytes() if REGISTRY.exists() else None
        original=json.loads(previous) if previous is not None else {'sources':[]}
        merged=copy.deepcopy(original)
        for row in rows:
            overlaps=[r for r in merged['sources'] if (r['agent_id'],r['source_ip'])==(row['agent_id'],row['source_ip'])]
            if overlaps and overlaps != [row]:
                raise ValueError('Existing source registry conflict: '+row['source_ip'])
            if not overlaps:
                merged['sources'].append(row)
        if previous is not None:
            (a.out/'source_registry.before.json').write_bytes(previous)
        write_json(a.out/'source_registry.after.json',merged)
        # Журнал частичного импорта.
        success=failed=0
        with (a.out/'bulk-results.jsonl').open('x') as log:
            for ok, item in helpers.streaming_bulk(client,actions,chunk_size=200,
                    raise_on_error=False,raise_on_exception=True,yield_ok=True,max_retries=2):
                log.write(json.dumps({'ok':ok,'result':item},ensure_ascii=False)+'\n'); log.flush()
                success+=int(ok); failed+=int(not ok)
        client.indices.refresh(index=a.index)
        print(f'Created={success}; errors={failed}')
        if failed or success!=len(actions):
            raise RuntimeError('Partial import: inspect bulk-results.jsonl; do not start processing')
        # Обновление реестра только после успешного импорта.
        if (REGISTRY.read_bytes() if REGISTRY.exists() else None)!=previous:
            raise RuntimeError('Registry changed concurrently; do not start processing')
        if merged!=original or previous is None:
            tmp=REGISTRY.with_name(REGISTRY.name+'.'+a.run+'.tmp')
            with tmp.open('x') as f:
                tmp.chmod(0o600); json.dump(merged,f,indent=2); f.write('\n')
            tmp.replace(REGISTRY)
        print('Import finished. Ground truth stays in manifest.json; run shadow manually.')
    finally:
        client.close()


if __name__=='__main__':
    main()
