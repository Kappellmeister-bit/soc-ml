#!/usr/bin/env python3
"""Локальная оценка модели с подбором порога на контрольной выборке."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import sklearn
from sklearn.metrics import average_precision_score, precision_recall_curve
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import ssh_model as m


def measure(y, scores, threshold):
    pred = scores >= threshold
    tn, fp, fn, tp = [int(x) for x in m.confusion_matrix(y, pred, labels=[0, 1]).ravel()]
    divide = lambda a, b: a / b if b else None
    return {'threshold': threshold, 'tp': tp, 'tn': tn, 'fp': fp, 'fn': fn,
            'recall': divide(tp, tp+fn), 'fpr': divide(fp, fp+tn),
            'precision': divide(tp, tp+fp), 'f1': divide(2*tp, 2*tp+fp+fn),
            'fp_removed': divide(tn, fp+tn), 'auto_share': divide(tn+fn, len(y)),
            'average_precision': float(average_precision_score(y, scores)) if len(set(y)) == 2 else None}


def evaluate(data, out):
    manifest = json.loads((data/'dataset.json').read_text())
    for name, digest in manifest['sha256'].items():
        if hashlib.sha256((data/name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Input checksum mismatch: {name}')
    all_ids, all_groups = set(), set()
    sets = {}
    for split in manifest['splits']:
        ids, y, X, groups = m.read_csv(data/f'{split}.csv', allow_synthetic=True)
        if set(ids) & all_ids or groups & all_groups:
            raise ValueError(f'Split overlap: {split}')
        all_ids.update(ids); all_groups.update(groups)
        sets[split] = ids, y, X
    _, yt, Xt = sets['train_initial']
    _, yv, Xv = sets['validation']
    m.require_two_classes(yt, 'train', 10)
    m.require_two_classes(yv, 'validation', 5)
    model, scaler, _ = m.fit_initial(Xt, yt)
    sv = m.scores_for(model, scaler, Xv)
    threshold = m.select_threshold(sv, yv)
    report = {'provenance': manifest['provenance'], 'seed': manifest['seed'],
              'sklearn_version': sklearn.__version__, 'dataset_sha256': m.file_digest(data/'dataset.json'),
              'policy': m.APPROVAL_POLICY,
              'validation': {'default': measure(yv, sv, .5), 'auto_fp': measure(yv, sv, threshold)}}
    report['initial_gate_pass'] = m.approved_quality(m.quality_scores(sv, yv, threshold))
    # Фиксация порога до оценки на тестовой выборке.
    out.mkdir(parents=True, exist_ok=False)
    (out/'validation_policy.json').write_text(json.dumps(report, indent=2)+'\n')
    for split in ('validation', 'test'):
        ids, y, X = sets[split]
        scores = m.scores_for(model, scaler, X)
        report[split] = {'default': measure(y, scores, .5), 'auto_fp': measure(y, scores, threshold),
                         'by_rule': {rule: measure(y[mask], scores[mask], threshold)
                                     for rule, mask in [('5712', X[:, -1] == 0), ('5763', X[:, -1] == 1)]}}
        with (out/f'{split}_scores.csv').open('w', newline='') as fp:
            w = csv.writer(fp); w.writerow(['feature_doc_id','label','score','predicted_at_0.5','auto_fp'])
            w.writerows(zip(ids, y, scores, (scores>=.5).astype(int), (scores<threshold).astype(int)))
        precision, recall, pr_thresholds = precision_recall_curve(y, scores)
        with (out/f'{split}_pr.csv').open('w', newline='') as fp:
            w = csv.writer(fp); w.writerow(['precision','recall','threshold'])
            w.writerows(zip(precision, recall, list(pr_thresholds)+['']))
    (out/'metrics.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.data, args.out), indent=2))
