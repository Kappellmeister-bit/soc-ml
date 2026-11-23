"""Offline integration checks against the installed SSH v3 model and candidate runner.

This test creates short-lived, artificial CSVs under tempfile.TemporaryDirectory.
It never references the live Wazuh/Indexer, active model registry, or datasets.
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


MODEL_SOURCE = Path(os.environ.get('SOCML_ML_SCRIPTS', str(Path(__file__).resolve().parents[1] / 'ml'))).resolve()
RUNNER_SOURCE = Path(os.environ.get('SOCML_RUNNER', str(Path(__file__).resolve().parents[1] / 'ml' / 'ssh_feedback_candidate_runner.py'))).resolve()


def load_runtime_modules():
    if not MODEL_SOURCE.is_dir():
        raise RuntimeError('Set SOCML_ML_SCRIPTS=/opt/soc-ml/scripts')
    if not (MODEL_SOURCE / 'ssh_model.py').is_file():
        raise RuntimeError('No ssh_model.py at SOCML_ML_SCRIPTS')
    if not RUNNER_SOURCE.is_file():
        raise RuntimeError('Set SOCML_RUNNER to the existing ssh_feedback_candidate_runner.py')
    sys.path.insert(0, str(MODEL_SOURCE))
    import ssh_model
    spec = importlib.util.spec_from_file_location('ssh_feedback_candidate_runner', str(RUNNER_SOURCE))
    if spec is None or spec.loader is None:
        raise RuntimeError('Cannot import candidate runner from provided path')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return ssh_model, module


ssh_model, runner = load_runtime_modules()


def artificial_row(prefix, label, serial):
    """Deliberate fixture, NOT a verified SOC event or training observation."""
    n = (30 + (serial % 6)) if label else (8 + serial % 4)
    source_ip = f"198.18.{serial // 240}.{serial % 240 + 1}"
    group = f"fixture-agent-{serial}|{source_ip}"
    source = 'observed_attack' if label else 'observed_benign'
    # Observed_* is a TEST STUB required by the real candidate-runner validator.
    # It must never be exported or copied outside this disposable test directory.
    features = {
        'failure_events': n,
        'unique_accounts': (8 + serial % 4) if label else (1 + serial % 2),
        'distinct_source_ports': n - 1 if label else 2 + serial % 2,
        'events_per_minute': n / 2,
        'max_events_10s': (15 + serial % 4) if label else 3 + serial % 2,
        'event_span_seconds': 50 + serial % 10 if label else 85 + serial % 10,
        'missing_port_events': serial % 2,
        'prior_failures_24h': (80 + serial % 10) if label else (4 + serial % 2),
        'prior_successes_24h': 0 if label else 12 + serial % 3,
        'prior_distinct_accounts_24h': (9 + serial % 4) if label else 2,
        'prior_bruteforce_alerts_7d': (4 + serial % 3) if label else 0,
        'source_context_known': 0 if label else 1,
        'known_automation_source': 0 if label else 1,
        'is_password_failure_alert': serial % 2,
    }
    return dict(
        feature_doc_id=f'FIXTURE-ONLY-{prefix}-{serial}-{label}',
        label=str(label),
        agent_id=f'fixture-agent-{serial}',
        source_ip=source_ip,
        event_type='ssh_bruteforce_alert',
        feature_version='v3',
        label_source=source,
        dataset_group=group,
        **features,
    )


def dump_csv(path, rows):
    with path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(ssh_model.CSV_COLUMNS))
        writer.writeheader()
        writer.writerows(rows)


def fixture_data(folder):
    # Each class is present in train, validation and feedback. Every group is unique.
    train = [artificial_row('train', c, i) for c in (0, 1) for i in range(1 + 30*c, 11 + 30*c)]
    valid = [artificial_row('validation', c, i) for c in (0, 1) for i in range(61 + 30*c, 66 + 30*c)]
    feedback = [artificial_row('feedback', c, i) for c in (0, 1) for i in range(121 + 30*c, 124 + 30*c)]
    # Note: the serial numbers do not overlap between splits; groups distinct as well.
    paths = [folder / 'train.csv', folder / 'validation.csv', folder / 'feedback.csv']
    for p, data in zip(paths, (train, valid, feedback)):
        dump_csv(p, data)
    return (*paths, feedback)


def make_manifest(path, rows, model_version, validation_sha):
    manifest = {
        'feedback_sha256': ssh_model.file_digest(path),
        'model_version': model_version,
        'validation_sha256': validation_sha,
        'feature_version': 'v3',
        'rows': len(rows),
        'labels': [
            {
                'feature_doc_id': row['feature_doc_id'],
                'verdict': 'tp' if row['label'] == '1' else 'fp',
                'label_event_id': f"FIXTURE-LABEL-{row['feature_doc_id']}",
            }
            for row in rows
        ],
    }
    path.with_name(path.stem + '.manifest.json').write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='socml-fixture-lifecycle-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = self.root / 'TEST-ONLY-model-registry'
        self.train, self.val, self.feedback, self.feedback_rows = fixture_data(self.root)

    def init_model(self):
        ssh_model.train(SimpleNamespace(
            store=str(self.store), train_file=str(self.train),
            validation_file=str(self.val),
        ))
        initial_meta = ssh_model.json_read(self.store / 'versions' / 'v0001.json')
        self.assertTrue(initial_meta['approved'], 'Artificial fixture must pass first validation')
        self.assertEqual(initial_meta['feature_version'], 'v3')
        self.assertEqual(initial_meta['kind'], 'initial')
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], None)
        ssh_model.promote(SimpleNamespace(store=str(self.store), version='v0001'))
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], 'v0001')
        return initial_meta

    def test_train_update_candidate_promote_rollback(self):
        initial = self.init_model()
        self.assertEqual(runner.preflight(self.store, self.root / 'missing.csv')['status'], 'no_feedback')
        make_manifest(self.feedback, self.feedback_rows, 'v0001', initial['validation_sha256'])
        self.assertEqual(runner.preflight(self.store, self.feedback)['status'], 'ready')
        outcome = runner.execute(self.store, self.feedback)
        self.assertEqual(outcome['status'], 'created')
        self.assertEqual(outcome['candidate'], 'v0002')
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], 'v0001')
        self.assertEqual(runner.preflight(self.store, self.feedback)['status'], 'already_created')
        self.assertEqual(runner.execute(self.store, self.feedback)['status'], 'already_created')
        self.assertEqual(len(list((self.store / 'versions').glob('*.json'))), 2)
        version2 = ssh_model.json_read(self.store / 'versions' / 'v0002.json')
        self.assertTrue(version2['approved'], 'Artificial fixture should not degrade validation')
        self.assertEqual(version2['previous_version'], 'v0001')
        self.assertEqual(version2['kind'], 'incremental')
        ssh_model.promote(SimpleNamespace(store=str(self.store), version='v0002'))
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], 'v0002')
        ssh_model.rollback(SimpleNamespace(store=str(self.store), version='v0001'))
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], 'v0001')
        self.assertEqual(len(list((self.store / 'versions').glob('*.json'))), 2)

    def test_bad_checksum_refused(self):
        initial = self.init_model()
        make_manifest(self.feedback, self.feedback_rows, 'v0001', initial['validation_sha256'])
        # Tamper after hashing. No candidate should be saved.
        with self.feedback.open('a', encoding='utf-8') as f:
            f.write('\n')
        with self.assertRaisesRegex(ValueError, 'Контрольная сумма'):
            runner.preflight(self.store, self.feedback)
        self.assertFalse((self.store / 'versions' / 'v0002.json').exists())
        self.assertEqual(ssh_model.active_state(self.store)['active_version'], 'v0001')

    def test_validation_group_leakage_refused(self):
        initial = self.init_model()
        rows = list(self.feedback_rows)
        rows[0] = dict(rows[0], dataset_group=artificial_row('validation', 0, 61)['dataset_group'])
        dump_csv(self.feedback, rows)
        make_manifest(self.feedback, rows, 'v0001', initial['validation_sha256'])
        with self.assertRaisesRegex(ValueError, 'пересечение'):
            runner.preflight(self.store, self.feedback)
        self.assertFalse((self.store / 'versions' / 'v0002.json').exists())


if __name__ == '__main__':
    unittest.main()
