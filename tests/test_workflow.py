"""No real Indexer/Wazuh or registry is contacted by these tests."""
import copy
import datetime
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PACKAGE = Path(__file__).resolve().parents[1]
MODULES = PACKAGE / 'ml'
VM_SRC = Path(os.getenv('SOCML_ML_SCRIPTS', str(Path(__file__).resolve().parents[1] / 'ml')))
sys.path.insert(0, str(MODULES))
sys.path.insert(1, str(VM_SRC))

try:
    import opensearchpy
except ImportError:
    fake = types.ModuleType('opensearchpy')
    fake.ConflictError = type('ConflictError', (Exception,), {})
    fake.OpenSearch = object
    fake.helpers = types.SimpleNamespace(scan=lambda *a, **kw: None)
    sys.modules['opensearchpy'] = fake

import ssh_workflow_cycle as flow
import ssh_feedback_worker as worker
import ssh_feedback_export as exporter
import ssh_model

spec = importlib.util.spec_from_file_location('portal_workflow_repo', PACKAGE / 'portal' / 'app' / 'wazuh_repository.py')
portal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(portal)


class FakeClient:
    def __init__(self):
        self.writes = []
        self.closed = False
    def index(self, **kw):
        self.writes.append(kw)
        return {'result':'updated'}
    def close(self):
        self.closed = True


class CycleTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()
        self.args = flow.parse_args(['--skip-features', '--write'])

    def test_prototype_cycle_publishes_prototype(self):
        with patch.object(flow.ssh_inference, 'load_active', return_value=None), \
             patch.object(flow.ssh_shadow_pipeline, 'load_prototype'), \
             patch.object(flow.ssh_shadow_pipeline, 'predict', return_value={'created':0}) as predict:
            state = flow.cycle(self.client, self.args)
        self.assertEqual(state['mode'], 'prototype')
        self.assertEqual(len(self.client.writes), 1)
        self.assertEqual(self.client.writes[0]['index'], 'soc-ml-runtime-v1')
        self.assertEqual(self.client.writes[0]['body']['model_version'], 'prototype-v3-0002')
        predict.assert_called_once()

    def test_approved_publishes_only_approved(self):
        with patch.object(flow.ssh_inference, 'load_active', return_value=('v0007', {}, 0.5)), \
             patch.object(flow.ssh_inference, 'run', return_value={'model':'v0007','written':1}) as infer, \
             patch.object(flow.ssh_shadow_pipeline, 'predict') as proto:
            state = flow.cycle(self.client, self.args)
        self.assertEqual(state['model_version'], 'v0007')
        self.assertEqual(self.client.writes[0]['body']['mode'], 'approved')
        infer.assert_called_once()
        proto.assert_not_called()

    def test_preview_has_no_index_writes(self):
        self.args.write = False
        with patch.object(flow.ssh_inference, 'load_active', return_value=None), \
             patch.object(flow.ssh_shadow_pipeline, 'load_prototype'), \
             patch.object(flow.ssh_shadow_pipeline, 'predict', return_value={}):
            flow.cycle(self.client, self.args)
        self.assertEqual(self.client.writes, [])

    def test_failed_inference_does_not_publish_state(self):
        with patch.object(flow.ssh_inference, 'load_active', return_value=('v0002', {}, 0.5)), \
             patch.object(flow.ssh_inference, 'run', side_effect=RuntimeError('broken')):
            with self.assertRaisesRegex(RuntimeError, 'broken'):
                flow.cycle(self.client, self.args)
        self.assertEqual(self.client.writes, [])

    def test_concurrent_switch_does_not_publish_old_version(self):
        with patch.object(flow, 'selection', side_effect=[
                {'mode':'approved','model_version':'v0001'},
                {'mode':'approved','model_version':'v0002'}]), \
             patch.object(flow.ssh_inference, 'run', return_value={'model':'v0001'}):
            with self.assertRaisesRegex(RuntimeError, 'Реестр изменён'):
                flow.cycle(self.client, self.args)
        self.assertEqual(self.client.writes, [])

    def test_no_mode_publish_for_invalid_version(self):
        with self.assertRaises(ValueError):
            flow.publish_runtime(self.client, {'mode':'approved','model_version':'prototype-v3-0002'})
        self.assertFalse(self.client.writes)


class PortalTests(unittest.TestCase):
    def setUp(self):
        self.repo = portal.WazuhRepository.__new__(portal.WazuhRepository)

    def runtime(self, mode, version, minutes=0):
        stamp = (datetime.datetime.now(datetime.timezone.utc)
                 - datetime.timedelta(minutes=minutes)).isoformat()
        self.repo._request = lambda *args, **kwargs: {'_source': {
            'timestamp': stamp, 'mode': mode, 'model_version': version, 'feature_version': 'v3'}}
        return self.repo._runtime_state()

    def test_approved_status(self):
        self.assertEqual(self.runtime('approved','v0001')['model_version'], 'v0001')

    def test_prototype_status(self):
        self.assertEqual(self.runtime('prototype','prototype-v3-0002')['mode'], 'prototype')

    def test_stale_status_hides_scores(self):
        self.assertEqual(self.runtime('approved','v0001',minutes=20)['mode'], 'unavailable')

    def test_bad_version_hides_scores(self):
        self.assertEqual(self.runtime('approved','prototype-v3-0002')['mode'], 'unavailable')

    def test_index_failure_hides_scores(self):
        def broken(*a, **kw): raise portal.WazuhError('no access')
        self.repo._request = broken
        self.assertEqual(self.repo._runtime_state()['mode'], 'unavailable')

    def test_verified_label_is_tied_to_latest_review(self):
        review = {'review_event_id': 'r2', 'verdict': 'tp'}
        source = {'wazuh_doc_id': 'a', 'review_event_id': 'r2',
                  'training_status': 'verified', 'verdict': 'tp',
                  'training_eligible': False}
        self.repo._request = lambda *a, **kw: {'hits': {'hits': [{'_source': source}]}}
        result = self.repo._get_verified_labels(['a'], {'a': [review]})
        self.assertEqual(result, {'a': {'verified': True, 'training_eligible': False}})

    def test_old_verified_label_not_shown_after_new_review(self):
        source = {'wazuh_doc_id': 'a', 'review_event_id': 'r1',
                  'training_status': 'verified', 'verdict': 'tp',
                  'training_eligible': True}
        self.repo._request = lambda *a, **kw: {'hits': {'hits': [{'_source': source}]}}
        result = self.repo._get_verified_labels(['a'], {
            'a': [{'review_event_id': 'r1', 'verdict':'tp'},
                  {'review_event_id': 'r2', 'verdict':'fp'}]})
        self.assertEqual(result, {})

    def test_prediction_version_filter(self):
        seen = []
        def request(path, *, body=None, method='POST'):
            seen.append(body)
            return {'hits': {'hits': [
                {'_source': {'wazuh_doc_id':'a','model_version':'v0001',
                             'predicted_attack':True,'attack_probability':0.7,'threshold':0.5}},
                {'_source': {'wazuh_doc_id':'b','model_version':'v0002',
                             'predicted_attack':True,'attack_probability':0.9,'threshold':0.5}},
            ]}}
        self.repo._request = request
        result = self.repo._get_predictions(['a','b'], 'v0001')
        self.assertEqual(list(result), ['a'])
        self.assertIn({'term': {'model_version':'v0001'}}, seen[0]['query']['bool']['filter'])


class WorkerTests(unittest.TestCase):
    def test_no_active_does_not_connect(self):
        with tempfile.TemporaryDirectory() as td, \
             patch.object(exporter,'active_metadata', return_value=None), \
             patch.object(worker.ssh_features,'get_client') as get_client:
            args = SimpleNamespace(store=td,output_dir=td,max_records=100,execute=True)
            result = worker.run(args)
        self.assertEqual(result['status'], 'no_active_model')
        get_client.assert_not_called()

    def test_pending_does_not_scan(self):
        with tempfile.TemporaryDirectory() as td, \
             patch.object(exporter,'active_metadata', return_value={'version':'v0001'}), \
             patch.object(worker,'pending_candidate', return_value=['v0002']), \
             patch.object(worker.dataset,'read_index') as scan:
            result = worker.process(object(), Path(td), Path(td),execute=True)
        self.assertEqual(result['status'],'pending_candidate')
        scan.assert_not_called()

    def test_empty_feed_does_not_write(self):
        with tempfile.TemporaryDirectory() as td, \
             patch.object(exporter,'active_metadata', return_value={'version':'v0001'}), \
             patch.object(worker,'pending_candidate', return_value=[]), \
             patch.object(worker.dataset,'read_index', return_value=[]), \
             patch.object(exporter,'select_rows', return_value=([],[],{})), \
             patch.object(exporter,'write_files') as writer:
            result = worker.process(object(), Path(td), Path(td), execute=True)
        self.assertEqual(result['status'], 'no_feedback')
        writer.assert_not_called()

    def test_readonly_ready_no_files(self):
        with tempfile.TemporaryDirectory() as td, \
             patch.object(exporter,'active_metadata', return_value={'version':'v0001'}), \
             patch.object(worker,'pending_candidate', return_value=[]), \
             patch.object(worker.dataset,'read_index', return_value=[]), \
             patch.object(exporter,'select_rows', return_value=([{'feature_doc_id':'id1'}],[{'label_event_id':'label1'}],{})), \
             patch.object(exporter,'csv_bytes', return_value=b'a,b\nx,y\n'), \
             patch.object(exporter,'write_files') as writer:
            result = worker.process(object(), Path(td), Path(td), execute=False)
        self.assertEqual(result['status'], 'ready')
        self.assertFalse(list(Path(td).glob('feedback*.csv')))
        writer.assert_not_called()


if __name__ == '__main__': unittest.main()
