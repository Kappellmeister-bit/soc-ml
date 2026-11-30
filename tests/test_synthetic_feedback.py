import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from test_full_worker_fake import fake_index_rows, fixture_data, ssh_model, worker
from test_ssh_review_verify import FakeClient
import ssh_review_verify as bridge
import verify_synthetic_feedback as batch


def test_synthetic_batch_verifies_only_matching_manual_review():
    c = FakeClient()
    aid = 'socml-syn-pilot-u1-synthetic-1'
    c.review['_source']['wazuh_doc_id'] = aid
    c.feature['_source']['wazuh_doc_id'] = aid
    c.alert['_id'] = aid
    c.alert['_source']['agent']['name'] = 'synthetic-ssh-lab'
    c.alert['_source']['rule']['description'] = '[SYNTHETIC SOC-ML pilot-u1] SSH rule 5712'
    bridge.prepare_mapping(c, True)
    src = dict(wazuh_doc_id='synthetic-1', feature_doc_id='old-feature', label=1,
               label_source='synthetic_scenario', split='update_1', dataset_group='002|192.0.2.10', rule_id='5712')
    row = dict(src, original_wazuh_doc_id=src['wazuh_doc_id'], original_feature_doc_id=src['feature_doc_id'],
               wazuh_doc_id=aid, feature_doc_id=c.feature['_id'], wazuh_index=c.alert['_index'])
    batch.verify_batch(c, [row], [src], 'a'*64, False)
    assert c.writes == 0
    batch.verify_batch(c, [row], [src], 'a'*64, True)
    assert c.writes == 1
    assert next(iter(c.label_docs.values()))['source_type'] == 'synthetic_attack'
    batch.verify_batch(c, [row], [src], 'a'*64, True)
    assert c.writes == 1
    import pytest
    with pytest.raises(ValueError):
        batch.verify_batch(c, [dict(row, label=0)], [src], 'a'*64, True)
    with pytest.raises(ValueError):
        batch.verify_batch(c, [dict(row, split='test')], [dict(src, split='test')], 'a'*64, True)


def test_synthetic_feedback_worker_real_training():
    with TemporaryDirectory() as t:
        base = Path(t)
        store = base/'registry'
        train, val, _, feed = fixture_data(base)
        ssh_model.train(SimpleNamespace(store=str(store), train_file=str(train), validation_file=str(val), allow_synthetic=True))
        ssh_model.promote(SimpleNamespace(store=str(store), version='v0001'))
        features, labels, reviews = fake_index_rows(feed)
        for f,l,r in zip(features, labels, reviews):
            aid = 'socml-syn-' + f['_source']['wazuh_doc_id']
            for hit in (f,l,r):
                hit['_source']['wazuh_doc_id'] = aid
            l['_source']['source_type'] = 'synthetic_attack' if l['_source']['verdict']=='tp' else 'synthetic_benign'
            r['_source']['origin'] = 'portal'
        active = worker.exporter.active_metadata(store)
        assert not worker.exporter.select_rows(features, labels, reviews, dict(active, allow_synthetic=False))[0]
        mapping = {'soc-ml-features-v3':features, 'soc-ml-labels-v1':labels, 'soc-ml-reviews-v1':reviews}
        with patch.object(worker.dataset,'read_index',side_effect=lambda c,i,m:mapping[i]):
            result = worker.process(object(), store, base/'export', execute=True)
            assert result['status']=='created' and result['eligible']==len(feed)
            assert ssh_model.active_state(store)['active_version']=='v0001'
            assert worker.process(object(), store, base/'export', execute=True)['status'] == ('pending_candidate' if result['approved'] else 'already_created')
        rows = next((base/'export').glob('*.csv'))
        assert 'synthetic_scenario' in rows.read_text()
