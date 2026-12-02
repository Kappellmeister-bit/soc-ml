#!/usr/bin/env python3
"""Подготовка контрольной порции окон с отдельной эталонной разметкой."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

FEATURES = ('n', 'ports', 'packets', 'bytes', 'fwd', 'bwd', 'syn', 'rst', 'ack',
            'no_reply', 'short', 'tcp', 'duration')
HASHES = {'port_scan': '8649d330fb99533c261ccec793aae4e8e89caeee066058593f750b69b6cd747b',
          'dos': 'b91057feecaeada7c9ff4c38bcda8ddc945499cc0f8c1ae28b0814ef9628a749'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--batch', required=True)
    p.add_argument('--split', choices=['test', 'update_1', 'update_2', 'update_3'], required=True)
    p.add_argument('--per-class', type=int, default=5)
    a = p.parse_args()
    if a.per_class < 1 or not a.batch or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_' for c in a.batch):
        p.error('Некорректная порция или размер выборки')
    events, truth = [], []
    for cat, expected in HASHES.items():
        path = a.data_dir / f'{cat}.csv'
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f'Неверная контрольная сумма: {path}')
        with path.open(newline='', encoding='utf-8') as f:
            rows = [r for r in csv.DictReader(f) if r['split'] == a.split]
        for label in ('0', '1'):
            part = [r for r in rows if r['label'] == label]
            count = min(a.per_class, len(part))
            if not count:
                raise ValueError(f'Нет объектов: {cat}, {label}')
            for i in range(count):
                r = part[i * (len(part)-1) // max(1, count-1)]
                events.append({'socml': {'schema': 'flow-window-v1', 'origin': 'cicids_replay',
                    'category': cat, 'batch_id': a.batch, 'window_id': r['window_id'],
                    'window_end': r['available_at'], 'src_ip': r['Src IP'], 'dst_ip': r['Dst IP'],
                    'features': {k: float(r[k]) for k in FEATURES}}})
                truth.append({'batch_id': a.batch, 'category': cat, 'window_id': r['window_id'],
                    'label': int(label), 'split': a.split, 'attack_type': r['attack_type'],
                    'source_file': r['source_file']})
    a.out.mkdir(parents=True, exist_ok=False)
    for name, rows in [('events.jsonl', events), ('truth.jsonl', truth)]:
        with (a.out / name).open('x', encoding='utf-8') as f:
            for row in rows:
                f.write(json.dumps(row, ensure_ascii=False) + '\n')
    print('Подготовлено окон:', len(events))


if __name__ == '__main__':
    main()
