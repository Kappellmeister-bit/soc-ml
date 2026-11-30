#!/usr/bin/env python3
"""Подтверждение решений аналитика по манифесту синтетических данных."""
import argparse
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import ssh_review_verify as bridge
import ssh_labels


def check_manifest(imported, original):
    originals = {r['wazuh_doc_id']: r for r in original}
    seen = set()
    if not imported:
        raise ValueError('Empty manifest')
    for r in imported:
        src = originals[r['original_wazuh_doc_id']]
        if (r['wazuh_doc_id'] in seen or not r['wazuh_doc_id'].startswith('socml-syn-') or
            not r['wazuh_doc_id'].endswith('-' + src['wazuh_doc_id']) or
            src['split'] not in ('update_1', 'update_2', 'update_3') or
            src['label_source'] != 'synthetic_scenario' or src['label'] not in (0, 1) or
            any(r[k] != src[k] for k in ('label', 'label_source', 'split', 'dataset_group', 'rule_id')) or
            r['original_feature_doc_id'] != src['feature_doc_id']):
            raise ValueError('Invalid or non-update manifest row: ' + r['wazuh_doc_id'])
        seen.add(r['wazuh_doc_id'])


def verify_batch(client, rows, original, manifest_sha, write=False):
    check_manifest(rows, original)
    bridge.require_mapping(client)
    prepared = []
    for row in rows:
        aid = row['wazuh_doc_id']
        review = bridge.latest_review(client, aid)
        verdict = 'tp' if row['label'] == 1 else 'fp'
        args = SimpleNamespace(alert_id=aid, review_id=review['review_event_id'], verdict=verdict,
                               source_type='synthetic_attack' if verdict == 'tp' else 'synthetic_benign',
                               evidence=f'Synthetic scenario manifest SHA256={manifest_sha}; original={row["original_wazuh_doc_id"]}',
                               verified_by='lab-manifest-verifier', allow_training=True, write=write)
        _, record = bridge.build_label(client, **{k:v for k,v in vars(args).items() if k != 'write'})
        if (record['wazuh_index'] != row['wazuh_index'] or record['feature_doc_id'] != row['feature_doc_id'] or
            record['rule_id'] != str(row['rule_id']) or
            record['agent_id'] + '|' + record['source_ip'] != row['dataset_group']):
            raise ValueError('Manifest identity differs from live features: ' + aid)
        prepared.append(args)
    created = sum(bridge.verify(client, args) for args in prepared)
    print(json.dumps({'checked': len(prepared), 'created': created, 'write': write}))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--original', type=Path, required=True)
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=9200)
    p.add_argument('--user', default='admin')
    p.add_argument('--ca', default='/etc/wazuh-indexer/certs/root-ca.pem')
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    payload = a.manifest.read_bytes()
    rows = json.loads(payload)
    original = [json.loads(line) for line in a.original.read_text().splitlines() if line.strip()]
    check_manifest(rows, original)
    client = ssh_labels.connect(a)
    try:
        verify_batch(client, rows, original, hashlib.sha256(payload).hexdigest(), a.write)
    finally:
        client.close()


if __name__ == '__main__':
    main()
