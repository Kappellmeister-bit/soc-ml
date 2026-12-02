#!/usr/bin/env python3
# Первичные модели сетевых категорий
import argparse
import csv
import sys
from pathlib import Path

import ssh_model as m
import numpy as np

FEATURES = ('n', 'ports', 'packets', 'bytes', 'fwd', 'bwd', 'syn', 'rst', 'ack',
            'no_reply', 'short', 'tcp', 'duration')
SPLITS = ('train_initial', 'validation', 'update_1', 'update_2', 'update_3', 'test')
CONFIG = {
    'port_scan': ('8649d330fb99533c261ccec793aae4e8e89caeee066058593f750b69b6cd747b',
                  ((66,22),(60,32),(33,3),(26,10),(13,13),(20,43))),
    'dos': ('b91057feecaeada7c9ff4c38bcda8ddc945499cc0f8c1ae28b0814ef9628a749',
            ((85,7176),(16,1256),(38,257),(37,305),(47,839),(69,21380))),
}


def load(name, path):
    digest, expected = CONFIG[name]
    m.require(m.file_digest(path) == digest, f'Неверный SHA256: {path}')
    rows = {s: [] for s in SPLITS}
    ids, blocks = set(), {}
    with path.open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            s, key = r['split'], r['window_id']
            group = r['source_file'] + '|' + r['block']
            m.require(s in rows and key not in ids and blocks.get(group, s) == s,
                      f'Некорректное разделение: {key}')
            ids.add(key)
            blocks[group] = s
            y = int(r['label'])
            m.require(y in (0, 1), 'Некорректная метка')
            rows[s].append(([float(r[k]) for k in FEATURES], y, key, group, r['available_at']))
    result = {}
    for s, (tp, fp) in zip(SPLITS, expected):
        rr = rows[s]
        X = np.asarray([r[0] for r in rr], dtype=np.float64)
        y = np.asarray([r[1] for r in rr], dtype=np.int64)
        m.require(np.isfinite(X).all() and (X >= 0).all(), 'Некорректные признаки')
        m.require(int(y.sum()) == tp and len(y) - tp == fp, f'Неверный состав {name}/{s}')
        result[s] = (X, y, [r[2] for r in rr], sorted({r[3] for r in rr}))
    for a, b in zip(SPLITS, SPLITS[1:]):
        m.require(max(r[4] for r in rows[a]) <= min(r[4] for r in rows[b]), 'Нарушена хронология')
    return result


def train(name, path, store, sets):
    m.require(not store.exists(), f'Каталог уже существует: {store}')
    Xt, yt, ids, groups = sets['train_initial']
    Xv, yv, _, val_groups = sets['validation']
    m.require_two_classes(yt, 'Начальное обучение', 10)
    m.require_two_classes(yv, 'Проверка', 5)
    model, scaler, weights = m.fit_initial(Xt, yt)
    scores = m.scores_for(model, scaler, Xv)
    threshold = m.select_threshold(scores, yv)
    metrics = m.quality_scores(scores, yv, threshold)
    approved = m.approved_quality(metrics)
    payload = {'model': model, 'scaler': scaler, 'feature_names': list(FEATURES),
               'threshold': threshold}
    meta = {'version': 'v0001', 'previous_version': None, 'kind': 'initial',
            'created_at': m.now_utc(), 'event_type': name + '_alert',
            'feature_version': 'flow-window-v1', 'feature_names': list(FEATURES),
            'approval_policy': m.APPROVAL_POLICY, 'approved': approved,
            'threshold': threshold, 'metrics': metrics, 'weights': weights,
            'sklearn_version': m.sklearn_version, 'dataset_sha256': m.file_digest(path),
            'dataset_file': str(path.resolve()), 'label_source': 'CICIDS2017_improved',
            'training_split': 'train_initial', 'validation_split': 'validation',
            'training_examples': len(yt), 'validation_examples': len(yv),
            'trained_id_hashes': sorted(m.id_digest(v) for v in ids),
            'trained_groups': groups, 'validation_groups': val_groups,
            'activation_allowed': False, 'integration_status': 'pending'}
    m.save_version(store, 'v0001', payload, meta)
    m.summarize(f'{name} v0001', metrics)
    print(f'{name}: {"PASS" if approved else "FAIL"}; не активирована; {store}')
    return approved


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--check', action='store_true')
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--output', type=Path, default=Path('/var/lib/soc-ml/network-model-staging'))
    args = p.parse_args()
    base = args.data_dir
    paths = {name: base / f'{name}.csv' for name in CONFIG}
    data = {name: load(name, path) for name, path in paths.items()}
    print('OK: SHA256, состав, порядок признаков и разбиение обеих выборок')
    if args.check:
        return
    m.require(not args.output.exists(), f'Каталог уже существует: {args.output}')
    args.output.mkdir(mode=0o700, parents=True)
    passed = [train(name, paths[name], args.output / name, sets) for name, sets in data.items()]
    print('Модели сохранены отдельно от SSH. Indexer и службы не изменены.')
    if not all(passed):
        sys.exit(2)


if __name__ == '__main__':
    main()
