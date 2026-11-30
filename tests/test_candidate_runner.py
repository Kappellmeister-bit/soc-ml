import csv
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(os.getenv('SOCML_ML_SCRIPTS', str(Path(__file__).resolve().parents[1] / 'ml')))
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import ssh_model
import ssh_feedback_candidate_runner as runner


BASE = {
 'failure_events':'8', 'unique_accounts':'1', 'distinct_source_ports':'8',
 'events_per_minute':'4', 'max_events_10s':'5','event_span_seconds':'35',
 'missing_port_events':'0','prior_failures_24h':'10', 'prior_successes_24h':'0',
 'prior_distinct_accounts_24h':'1','prior_bruteforce_alerts_7d':'0',
 'source_context_known':'0','known_automation_source':'0','is_password_failure_alert':'0'
}

def row(i, group=None, source='observed_attack', label='1'):
    return {
       'feature_doc_id':f'feature-{i}', 'label':label,
       'agent_id':'002','source_ip':f'192.0.2.{i}',
       'event_type':'ssh_bruteforce_alert','feature_version':'v3',
       'label_source':source,'dataset_group': group or f'002|192.0.2.{i}',
       **BASE
    }

def write_csv(path, rows):
    with path.open('w', encoding='utf-8', newline='') as f:
        w=csv.DictWriter(f, fieldnames=ssh_model.CSV_COLUMNS)
        w.writeheader(); w.writerows(rows)


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.store = self.base / 'models'
        (self.store / 'versions').mkdir(parents=True)
        self.feedback = self.base / 'feedback.csv'
        self.validation = self.base / 'validation.csv'
        write_csv(self.validation, [row(201), row(202,source='observed_benign',label='0')])
        self.meta = {
            'version':'v0001', 'feature_version':'v3', 'approved':True,
            'validation_file':str(self.validation),
            'validation_sha256':ssh_model.file_digest(self.validation),
            'trained_id_hashes':[], 'trained_groups':[],
        }
        self.save_meta(self.meta)
        (self.store / 'active.json').write_text(json.dumps({'active_version':'v0001','history':['v0001']}))
        self.write_feedback([row(1)])

    def save_meta(self, meta):
        (self.store/'versions'/f'{meta["version"]}.json').write_text(json.dumps(meta))

    def write_feedback(self, rows):
        write_csv(self.feedback, rows)
        manifest = {
          'model_version':'v0001', 'feature_version':'v3',
          'feedback_sha256':ssh_model.file_digest(self.feedback),
          'validation_sha256':self.meta['validation_sha256'],
          'rows':len(rows),
          'labels':[{'feature_doc_id':r['feature_doc_id'],
                     'label_event_id':f'label-{r["feature_doc_id"]}',
                     'verdict':'tp' if r['label']=='1' else 'fp'} for r in rows]
        }
        self.feedback.with_name('feedback.manifest.json').write_text(json.dumps(manifest))

    def test_ready_default_read_only(self):
        state=runner.preflight(self.store,self.feedback)
        self.assertEqual(state['status'],'ready')
        self.assertFalse((self.store/'.ssh-feedback-candidate.lock').exists())

    def test_no_active(self):
        (self.store/'active.json').unlink()
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'no_active_model')

    def test_no_feedback(self):
        self.feedback.unlink()
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'no_feedback')

    def test_wrong_checksum(self):
        with self.feedback.open('a') as f:f.write('bad')
        with self.assertRaisesRegex(ValueError,'сумма'):
            runner.preflight(self.store,self.feedback)

    def test_controlled_rejected(self):
        self.write_feedback([row(1,source='controlled_attack')])
        with self.assertRaisesRegex(ValueError,'источник'):
            runner.preflight(self.store,self.feedback)

    def test_validation_overlap(self):
        self.write_feedback([row(201)])
        with self.assertRaisesRegex(ValueError,'контрольной'):
            runner.preflight(self.store,self.feedback)

    def test_trained_group_rejected(self):
        self.meta['trained_groups']=['002|192.0.2.1']
        self.save_meta(self.meta)
        with self.assertRaisesRegex(ValueError,'повторное'):
            runner.preflight(self.store,self.feedback)

    def test_candidate_already_created(self):
        self.save_meta({'version':'v0002', 'kind':'incremental',
                        'feedback_sha256':ssh_model.file_digest(self.feedback),
                        'previous_version':'v0001','approved':False})
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'already_created')

    def test_different_pending_candidate(self):
        self.save_meta({'version':'v0002','kind':'incremental',
                        'feedback_sha256':'other','previous_version':'v0001','approved':True})
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'pending_candidate')

    def test_rejected_candidate_does_not_block_new_batch(self):
        self.save_meta({'version':'v0002','kind':'incremental',
                        'feedback_sha256':'other','previous_version':'v0001','approved':False})
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'ready')

    def test_execute_once_then_idempotent(self):
        def fake_update(args):
            self.assertEqual(args.store,str(self.store))
            self.save_meta({'version':'v0002','kind':'incremental',
                            'feedback_sha256':ssh_model.file_digest(self.feedback),
                            'previous_version':'v0001','approved':False})
        with patch.object(runner.ssh_model,'update',side_effect=fake_update) as u:
            self.assertEqual(runner.execute(self.store,self.feedback)['status'],'created')
            self.assertEqual(runner.execute(self.store,self.feedback)['status'],'already_created')
            self.assertEqual(u.call_count,1)

    def test_execute_no_model_no_lock(self):
        (self.store/'active.json').unlink()
        with patch.object(runner.ssh_model,'update') as u:
            self.assertEqual(runner.execute(self.store,self.feedback)['status'],'no_active_model')
            u.assert_not_called()
        self.assertFalse((self.store/'.ssh-feedback-candidate.lock').exists())

    def test_update_failure_is_not_success(self):
        with patch.object(runner.ssh_model,'update',side_effect=ValueError('problem')):
            with self.assertRaisesRegex(ValueError,'problem'):
                runner.execute(self.store,self.feedback)
        self.assertEqual(runner.preflight(self.store,self.feedback)['status'],'ready')

    def test_no_auto_activation(self):
        def fake_update(args):
            self.save_meta({'version':'v0002','kind':'incremental',
                            'feedback_sha256':ssh_model.file_digest(self.feedback),
                            'previous_version':'v0001','approved':True})
        with patch.object(runner.ssh_model,'update',side_effect=fake_update):
            runner.execute(self.store,self.feedback)
        self.assertEqual(ssh_model.active_state(self.store)['active_version'],'v0001')

    def test_orphan_model_blocks(self):
        (self.store/'versions'/'v0002.joblib').write_bytes(b'incomplete')
        with self.assertRaisesRegex(ValueError,'незавершённые'):
            runner.preflight(self.store,self.feedback)

    def test_missing_manifest(self):
        self.feedback.with_name('feedback.manifest.json').unlink()
        with self.assertRaisesRegex(ValueError,'манифеста'):
            runner.preflight(self.store,self.feedback)

if __name__ == '__main__':unittest.main()
