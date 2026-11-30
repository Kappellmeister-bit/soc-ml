#!/usr/bin/env python3
"""Генерация синтетических документов Wazuh без подключения к стенду."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import ssh_features as f
import ssh_model as m

SPLITS = {'train_initial': 200, 'update_1': 50, 'update_2': 50,
          'update_3': 50, 'validation': 75, 'test': 75}
INDEX = 'synthetic-ssh-events-v1'
EPOCH = datetime(2026, 1, 15, tzinfo=timezone.utc)
# Число попыток, длительность (с), число аккаунтов, прошлые ошибки и успехи.
# Диапазоны заданы сценариями, а не измерениями.
PROFILES = {
    'dictionary': ((12, 45), (15, 110), (3, 14), (0, 30), (0, 4)),
    'targeted': ((8, 24), (20, 115), (1, 3), (0, 20), (0, 5)),
    'slow_attempts': ((8, 16), (75, 118), (1, 5), (0, 15), (0, 5)),
    'stale_credentials': ((8, 30), (15, 115), (1, 4), (0, 35), (0, 15)),
    'automation_retry': ((10, 40), (10, 110), (1, 8), (0, 40), (0, 20)),
    'manual_mistakes': ((8, 16), (45, 118), (1, 5), (0, 15), (0, 8)),
}
SCENARIOS = {1: ('dictionary', 'targeted', 'slow_attempts'),
             0: ('stale_credentials', 'automation_retry', 'manual_mistakes')}


def dump_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def emit_doc(group, ip, serial, at, rule, account, port, rng):
    key = f'synthetic-{group}-{serial}'
    data = {'srcip': ip, 'dstuser': account}
    if port is not None:
        data['srcport'] = str(port)
    if rule == '5710':
        log = f'Invalid user {account} from {ip}'
    elif rule == '5715':
        log = f'Accepted password for {account} from {ip}'
    else:
        log = f'Failed password for {account} from {ip}'
    if port is not None:
        log += f' port {port} ssh2'
    # Проверка разбора full_log при отсутствии полей.
    if rule in ('5710', '5760') and port is not None and rng.random() < .15:
        data.pop('dstuser', None)
        data.pop('srcport', None)
    return {'_index': INDEX, '_id': key, '_source': {
        'id': key, 'timestamp': f.iso_time(at), 'rule': {'id': rule},
        'agent': {'id': 'synthetic-agent', 'name': 'synthetic-ssh-lab'},
        'data': data, 'full_log': log, 'synthetic': True,
    }}


def nested(doc, path):
    for key in path.split('.'):
        doc = doc.get(key, {})
    return doc


def memory_scan(documents, filters):
    """Имитация запросов экстрактора без записи."""
    for hit in documents:
        src = hit['_source']
        matches = True
        for spec in filters:
            op, fields = next(iter(spec.items()))
            field, value = next(iter(fields.items()))
            actual = nested(src, field)
            if op == 'term':
                matches &= actual == value
            elif op == 'terms':
                matches &= actual in value
            elif op == 'range':
                actual = f.parse_time(actual)
                for cmp, bound in value.items():
                    bound = f.parse_time(bound)
                    matches &= {'gte': actual >= bound, 'gt': actual > bound,
                                'lte': actual <= bound, 'lt': actual < bound}[cmp]
            else:
                raise ValueError(f'Unsupported query: {op}')
            if not matches:
                break
        if matches:
            yield hit


def make_group(rng, group, split, ip, role, registry, raw):
    rows = []
    # Контекст источника не определяет класс: в группе есть TP и FP.
    labels = [0, 0, 1, 1]
    rng.shuffle(labels)
    local = []
    targets = []
    def add(at, rule, account='user0', port=None):
        hit = emit_doc(group, ip, len(local), at, rule, account, port, rng)
        local.append(hit)
        return hit
    for j, label in enumerate(labels):
        # Семидневные окна истории не пересекаются.
        end = EPOCH + timedelta(days=9*j, minutes=group % 60)
        start = end - timedelta(seconds=120)
        name = rng.choice(SCENARIOS[label])
        bounds = PROFILES[name]
        n, span, users, old_fail, old_success = [rng.randint(*b) for b in bounds]
        users = min(users, n)
        rule = rng.choice(['5712', '5763'])
        underlying = f.ALERT_TO_SOURCE[rule]
        offsets = sorted([0, span] + [rng.uniform(0, span) for _ in range(n-2)])
        for k, offset in enumerate(offsets):
            account = f'user{k % users}'
            port = None if rng.random() < .07 else 20000 + rng.randrange(2000)
            add(end - timedelta(seconds=span-offset), underlying, account, port)
        for k in range(old_fail):
            add(start - timedelta(seconds=rng.randint(1, 86399)), rng.choice(['5710', '5760']),
                f'user{k % max(1, min(users, old_fail))}', 20000+rng.randrange(2000))
        for k in range(old_success):
            add(start - timedelta(seconds=rng.randint(1, 86399)), '5715', 'user0', 20000+rng.randrange(2000))
        for k in range(rng.randint(0, 3)):
            add(start - timedelta(days=rng.randint(2, 6), seconds=k), rng.choice(['5712', '5763']))
        alert = add(end, rule)
        alert['_source']['rule']['frequency'] = n
        targets.append((alert, label, name, j))
    # Штатный экстрактор с имитацией чтения Indexer.
    with patch.object(f, 'scan', side_effect=lambda client, filters: memory_scan(local, filters)):
        for alert, label, name, j in targets:
            events, start, end = f.find_events(None, alert, 2000)
            historic = f.history_features(None, alert, start, 30000, registry)
            feature_id, doc = f.make_document(alert, events, start, end, historic)
            doc['created_at'] = f.iso_time(end + timedelta(seconds=180))
            doc['synthetic'] = True
            row = {'feature_doc_id': feature_id, 'label': label, 'agent_id': doc['agent_id'],
                   'source_ip': ip, 'event_type': m.EXPECTED_EVENT, 'feature_version': m.FEATURE_VERSION,
                   'label_source': 'synthetic_scenario', 'dataset_group': f"{doc['agent_id']}|{ip}",
                   **doc['features']}
            assert set(row) == set(m.CSV_COLUMNS)
            evidence = {'feature_doc_id': feature_id, 'wazuh_index': INDEX, 'wazuh_doc_id': alert['_id'],
                        'label': label, 'label_source': 'synthetic_scenario', 'scenario': name,
                        'source_role': role, 'split': split, 'run_id': f'{group}-{j}',
                        'dataset_group': row['dataset_group'], 'timestamp': doc['timestamp'],
                        'rule_id': doc['rule_id']}
            rows.append((row, {'_id': feature_id, '_source': doc}, evidence))
    raw.extend(local)
    return rows


def generate(out, seed, group_counts):
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    registry_rows = []
    plan = []
    for split, count in group_counts.items():
        for _ in range(count):
            group = len(plan)
            ip = f'198.18.{group // 254}.{group % 254 + 1}'
            role = rng.choice(['unknown', 'automation', 'other'])
            if role != 'unknown':
                registry_rows.append({'agent_id': 'synthetic-agent', 'source_ip': ip, 'kind': role,
                                      'recorded_at': '2025-12-01T00:00:00Z', 'valid_from': '2025-12-01T00:00:00Z'})
            plan.append((group, split, ip, role))
    dump_json(out/'source_registry.json', {'sources': registry_rows})
    registry = f.load_source_registry(out/'source_registry.json')
    raw, features, evidence = [], [], []
    by_split = {name: [] for name in group_counts}
    for group, split, ip, role in plan:
        for row, doc, meta in make_group(rng, group, split, ip, role, registry, raw):
            by_split[split].append(row)
            features.append(doc)
            evidence.append(meta)
    for name, rows in by_split.items():
        with (out/f'{name}.csv').open('w', newline='', encoding='utf-8') as fp:
            writer = csv.DictWriter(fp, fieldnames=m.CSV_COLUMNS)
            writer.writeheader(); writer.writerows(rows)
    for name, rows in [('events', raw), ('features', features), ('manifest', evidence)]:
        with (out/f'{name}.jsonl').open('w', encoding='utf-8') as fp:
            for row in rows:
                fp.write(json.dumps(row, ensure_ascii=False, sort_keys=True)+'\n')
    summary = {'seed': seed, 'provenance': 'synthetic scenario assumptions; not measured Wazuh telemetry',
               'profiles': PROFILES, 'source_documents': len(raw), 'feature_documents': len(features),
               'splits': {name: {'count': len(rows), 'classes': dict(Counter(r['label'] for r in rows)),
                                  'groups': len({r['dataset_group'] for r in rows})}
                          for name, rows in by_split.items()},
               'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir())}}
    dump_json(out/'dataset.json', summary)
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--sample', action='store_true', help='Одна группа на выборку, всего 24 наблюдения')
    args = parser.parse_args()
    summary = generate(args.out, args.seed, dict.fromkeys(SPLITS, 1) if args.sample else SPLITS)
    print(json.dumps({k: summary[k] for k in ('feature_documents', 'source_documents', 'splits')}, indent=2))
