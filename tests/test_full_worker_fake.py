"""Full fixture: fake Indexer data -> CSV -> real sklearn partial_fit -> manual promote.

All rows are synthetic fixtures in tempfile. No actual Indexer or model store.
"""
import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

BUNDLE = Path(__file__).resolve().parents[1]
SRC = Path(os.environ.get('SOCML_ML_SCRIPTS', str(Path(__file__).resolve().parents[1] / 'ml')))
sys.path.insert(0, str(BUNDLE / 'ml'))
sys.path.insert(1, str(SRC))

# reuse fixtures and real library from independent lifecycle suite
from test_lifecycle import ssh_model, fixture_data, artificial_row
try:
    import opensearchpy
except ImportError:
    import types
    fake = types.ModuleType('opensearchpy')
    fake.ConflictError = type('ConflictError', (Exception,), {})
    fake.OpenSearch = object
    fake.helpers = types.SimpleNamespace(scan=lambda *args, **kwargs: None)
    sys.modules['opensearchpy'] = fake
import ssh_feedback_worker as worker


def fake_index_rows(rows):
    feats, labels, reviews = [], [], []
    for idx, row in enumerate(rows):
        aid, lid, rid = f'FIXTURE-WAZUH-{idx}', f'FIXTURE-LABEL-{idx}', f'FIXTURE-REVIEW-{idx}'
        feature_id = row['feature_doc_id']
        fields = {name: float(row[name]) for name in ssh_model.FEATURES}
        source = {'wazuh_doc_id': aid, 'wazuh_index':'wazuh-alerts-4.x-FAKE',
                  'rule_id': '5763' if fields['is_password_failure_alert'] else '5712',
                  'agent_id':row['agent_id'], 'source_ip':row['source_ip'],
                  'feature_version':'v3', 'event_type':'ssh_bruteforce_alert',
                  'features': fields}
        feats.append({'_id':feature_id, '_index':'soc-ml-features-v3', '_source':source})
        verdict = 'tp' if row['label'] == '1' else 'fp'
        labels.append({'_id':lid, '_source':{
            'label_event_id':lid, 'review_event_id':rid, 'wazuh_doc_id':aid,
            'wazuh_index':source['wazuh_index'], 'rule_id':source['rule_id'],
            'agent_id':row['agent_id'], 'source_ip':row['source_ip'],
            'feature_doc_id':feature_id, 'verdict':verdict,
            'source_type':row['label_source'], 'training_status':'verified',
            'training_eligible':True, 'created_at':'2026-11-23T18:00:00Z',
            'evidence':'FIXTURE ONLY - mock verification'} })
        reviews.append({'_id':rid, '_source':{
            'review_event_id':rid, 'wazuh_doc_id':aid, 'verdict':verdict,
            'created_at':'2026-11-23T17:00:00Z'}})
    return feats, labels, reviews


class FullFeedbackTest(unittest.TestCase):
    def test_export_and_update_once_without_activation(self):
        with tempfile.TemporaryDirectory(prefix='SOCML-TEST-ONLY-') as temp:
            work=Path(temp)
            store=work/'registry'
            train, val, _, feed_rows = fixture_data(work)
            ssh_model.train(SimpleNamespace(store=str(store), train_file=str(train),validation_file=str(val)))
            ssh_model.promote(SimpleNamespace(store=str(store),version='v0001'))
            feats, labels, reviews = fake_index_rows(feed_rows)
            mapping={'soc-ml-features-v3':feats, 'soc-ml-labels-v1':labels,
                     'soc-ml-reviews-v1':reviews}
            def scan(client, index, maximum):
                self.assertIn(index, mapping)
                return mapping[index]
            outdir=work/'export'
            with patch.object(worker.dataset,'read_index',side_effect=scan):
                preview=worker.process(object(),store,outdir,execute=False)
                self.assertEqual(preview['status'],'ready')
                self.assertEqual(preview['eligible'],6)
                self.assertFalse(outdir.exists())
                result=worker.process(object(),store,outdir,execute=True)
                self.assertEqual(result['status'],'created')
                self.assertEqual(result['candidate'],'v0002')
                self.assertEqual(ssh_model.active_state(store)['active_version'],'v0001')
                again=worker.process(object(),store,outdir,execute=True)
                self.assertEqual(again['status'],'pending_candidate')
            feedback=next(outdir.glob('feedback-*.csv'))
            ids, y, X, groups=ssh_model.read_csv(feedback)
            self.assertEqual(len(ids),6)
            self.assertEqual(len(list((store/'versions').glob('v*.json'))),2)
            self.assertEqual(ssh_model.active_state(store)['active_version'],'v0001')
            # Only operator can promote after checking candidate and backup.
            meta=json.loads((store/'versions'/'v0002.json').read_text())
            if meta['approved']:
                ssh_model.promote(SimpleNamespace(store=str(store), version='v0002'))
                self.assertEqual(ssh_model.active_state(store)['active_version'],'v0002')

if __name__ == '__main__': unittest.main()
