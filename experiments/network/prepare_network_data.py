#!/usr/bin/env python3
"""Подготовка исследовательских выборок Port Scan и DoS из CICIDS2017 Improved."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

import numpy as np
import pandas as pd

COLUMNS = ['id', 'Src IP', 'Dst IP', 'Dst Port', 'Protocol', 'Timestamp',
           'Flow Duration', 'Total Fwd Packet', 'Total Bwd packets',
           'Total Length of Fwd Packet', 'Total Length of Bwd Packet',
           'SYN Flag Count', 'RST Flag Count', 'ACK Flag Count', 'Label',
           'Attempted Category']
FEATURES = ['n', 'ports', 'packets', 'bytes', 'fwd', 'bwd', 'syn', 'rst', 'ack',
            'no_reply', 'short', 'tcp', 'duration']
SPLITS = ['train_initial', 'validation', 'update_1', 'update_2', 'update_3', 'test']
CONFIG = {
    'port_scan': {
        'files': ['thursday.csv', 'friday.csv'],
        'targets': ['Infiltration - Portscan', 'Portscan'],
        'bounds': ['2017-07-06 18:25', '2017-07-07 16:55', '2017-07-07 17:50',
                   '2017-07-07 17:55', '2017-07-07 18:05'],
        'detector': 'ports >= 5'},
    'dos': {
        'files': ['wednesday.csv'],
        'targets': ['DoS GoldenEye', 'DoS Hulk', 'DoS Slowhttptest', 'DoS Slowloris'],
        'bounds': ['2017-07-05 13:30', '2017-07-05 13:45', '2017-07-05 13:50',
                   '2017-07-05 13:55', '2017-07-05 14:05'],
        'detector': 'n >= 2 or packets >= 84'},
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def prepare_day(d, name, kind):
    if d.id.duplicated().any():
        raise ValueError(f'Повтор id в {name}')
    if d[COLUMNS].isna().any().any():
        raise ValueError(f'Пропуски в исходных полях {name}')
    if (d['Flow Duration'] < 0).any():
        raise ValueError(f'Отрицательная длительность в {name}')
    d = d.copy()
    d['completed'] = pd.to_datetime(d.Timestamp, format='mixed') + pd.to_timedelta(d['Flow Duration'], unit='us')
    d['time'] = d.completed.dt.floor('5s')
    d['target'] = d.Label.isin(CONFIG[kind]['targets'])
    d['other'] = ~(d.Label.eq('BENIGN') | d.target)
    d['pkts'] = d['Total Fwd Packet'] + d['Total Bwd packets']
    d['bytes_total'] = d['Total Length of Fwd Packet'] + d['Total Length of Bwd Packet']
    d['no_reply'] = d['Total Bwd packets'].eq(0).astype(int)
    d['short'] = d['Flow Duration'].lt(100000).astype(int)
    d['tcp'] = d.Protocol.eq(6).astype(int)
    keys = ['Src IP', 'Dst IP', 'time']
    g = d.groupby(keys, sort=True).agg(
        n=('id', 'size'), target=('target', 'sum'), other=('other', 'sum'),
        ports=('Dst Port', 'nunique'), packets=('pkts', 'sum'), bytes=('bytes_total', 'sum'),
        fwd=('Total Fwd Packet', 'sum'), bwd=('Total Bwd packets', 'sum'),
        syn=('SYN Flag Count', 'sum'), rst=('RST Flag Count', 'sum'), ack=('ACK Flag Count', 'sum'),
        no_reply=('no_reply', 'mean'), short=('short', 'mean'), tcp=('tcp', 'mean'),
        duration=('Flow Duration', 'mean')).reset_index()
    triggered = g[g.ports.ge(5) if kind == 'port_scan' else (g.n.ge(2) | g.packets.ge(84))].copy()
    mixed = triggered.target.gt(0) & triggered.target.lt(triggered.n)
    h = triggered[triggered.other.eq(0) & ~mixed].copy()
    h['label'] = h.target.gt(0).astype(int)
    subtypes = d[d.target].groupby(keys).Label.agg(lambda x: '|'.join(sorted(set(x))))
    h = h.join(subtypes.rename('attack_type'), on=keys)
    h['attack_type'] = h.attack_type.fillna('BENIGN')
    h['source_file'] = name
    h['available_at'] = h.time + pd.Timedelta(seconds=5)
    h['block'] = h.time.dt.floor('5min')
    h['window_id'] = [hashlib.sha256(f'{kind}|{name}|{a}|{b}|{t.isoformat()}'.encode()).hexdigest()
                      for a,b,t in zip(h['Src IP'], h['Dst IP'], h.time)]
    counts = {'source_rows': len(d), 'all_windows': len(g), 'triggered': len(triggered),
              'excluded_other': int(triggered.other.gt(0).sum()),
              'excluded_mixed_no_other': int((mixed & triggered.other.eq(0)).sum()),
              'included': len(h), 'tp': int(h.label.sum()), 'fp': int(h.label.eq(0).sum()),
              'target_flows': int(d.target.sum()), 'target_flows_in_included': int(h.target.sum())}
    assert counts['triggered'] == counts['excluded_other'] + counts['excluded_mixed_no_other'] + counts['included']
    return h, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    result = {'source_archive': args.archive.name, 'source_sha256': sha256(args.archive),
              'window_seconds': 5, 'time_basis': 'Timestamp + Flow Duration (microseconds)',
              'features': FEATURES, 'pandas_version': pd.__version__, 'numpy_version': np.__version__,
              'source_inventory': {}, 'datasets': {}}
    groups = {k: [] for k in CONFIG}
    with zipfile.ZipFile(args.archive) as z:
        for name in sorted(z.namelist()):
            if not name.endswith('.csv'):
                continue
            with z.open(name) as f:
                d = pd.read_csv(f, usecols=COLUMNS)
            result['source_inventory'][name] = {'rows': len(d), 'labels': {str(k): int(v) for k,v in d.Label.value_counts().items()}}
            for kind, cfg in CONFIG.items():
                if name in cfg['files']:
                    h, stats = prepare_day(d, name, kind)
                    groups[kind].append((h, stats))
    for kind, pairs in groups.items():
        cfg = CONFIG[kind]
        h = pd.concat([p[0] for p in pairs], ignore_index=True)
        h = h.sort_values(['time','Src IP','Dst IP','source_file']).reset_index(drop=True)
        h['split'] = np.select([h.time.lt(pd.Timestamp(t)) for t in cfg['bounds']], SPLITS[:-1], default='test')
        assert h.window_id.is_unique
        assert h.groupby('block').split.nunique().max() == 1
        assert np.isfinite(h[FEATURES].to_numpy(dtype=float)).all()
        assert not h[FEATURES].isna().any().any()
        assert set(h.split) == set(SPLITS)
        assert h.groupby('split').label.nunique().eq(2).all()
        assert (h.label.eq(1) == h.target.eq(h.n)).all() and h.other.eq(0).all()
        path = args.out / f'{kind}.csv'
        h.to_csv(path, index=False)
        counts = {}
        for split in SPLITS:
            part = h[h.split.eq(split)]
            counts[split] = {'count': len(part), 'tp': int(part.label.sum()),
                             'fp': int(part.label.eq(0).sum()),
                             'positive_sources': sorted(part.loc[part.label.eq(1),'Src IP'].unique()),
                             'attack_types': {str(k): int(v) for k,v in part.loc[part.label.eq(1),'attack_type'].value_counts().items()},
                             'time_min': str(part.time.min()), 'time_max': str(part.time.max()),
                             'blocks_5min': int(part.block.nunique())}
        pos = h[h.label.eq(1)]
        result['datasets'][kind] = {'config': cfg, 'source_stats': {str(p[0].source_file.iloc[0]): p[1] for p in pairs},
            'count': len(h), 'tp': int(h.label.sum()), 'fp': int(h.label.eq(0).sum()),
            'positive_sources': sorted(pos['Src IP'].unique()),
            'attack_types': {str(k): int(v) for k,v in pos.attack_type.value_counts().items()},
            'splits': counts, 'sha256': sha256(path)}
    (args.out / 'dataset_manifest.json').write_text(json.dumps(result, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    print(json.dumps({k: {s: [v['tp'],v['fp']] for s,v in x['splits'].items()} for k,x in result['datasets'].items()}, indent=2))


if __name__ == '__main__':
    main()
