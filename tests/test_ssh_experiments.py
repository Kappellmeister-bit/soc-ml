# Проверки синтетического эксперимента без Indexer.
import sys
import types
import tempfile
import unittest
from pathlib import Path
import numpy as np

try:
    import opensearchpy
except ImportError:
    fake = types.ModuleType('opensearchpy')
    fake.ConflictError = type('ConflictError', (Exception,), {})
    fake.OpenSearch = object
    fake.helpers = types.SimpleNamespace(scan=lambda *a, **kw: None)
    sys.modules['opensearchpy'] = fake

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experiments.generate_ssh_data import generate, SPLITS
from experiments.evaluate_ssh import evaluate, measure, m

class ExperimentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_deterministic_generation_and_group_separation(self):
        counts = dict.fromkeys(SPLITS, 1)
        a = generate(self.root/'a', 42, counts)
        b = generate(self.root/'b', 42, counts)
        self.assertEqual(a, b)
        self.assertEqual(a['feature_documents'], 24)
        seen = set()
        for split in counts:
            path = self.root/'a'/f'{split}.csv'
            _, y, _, groups = m.read_csv(path, allow_synthetic=True)
            self.assertEqual((len(y), y.sum()), (4, 2))
            self.assertFalse(groups & seen)
            seen.update(groups)
            with self.assertRaises(ValueError):
                m.read_csv(path)

    def test_strict_auto_fp_threshold(self):
        y = np.array([1, 0, 0]); scores = np.array([.2, .2, .1])
        threshold = m.select_threshold(scores, y)
        self.assertEqual(threshold, .2)
        result = measure(y, scores, threshold)
        self.assertEqual((result['fn'], result['tn'], result['fp']), (0, 1, 1))

    def test_gate_requires_exact_counts(self):
        self.assertTrue(m.approved_quality({'tp': 10, 'fn': 0, 'tn': 2, 'fp': 8}))
        self.assertFalse(m.approved_quality({'tp': 10, 'fn': 1, 'tn': 2, 'fp': 8}))
        self.assertFalse(m.approved_quality({'tp': 10, 'fn': 0, 'tn': 1, 'fp': 9}))
        self.assertFalse(m.approved_quality({'tp': 10, 'fn': 0, 'tn': 0, 'fp': 0}))

    def test_evaluation_checks_hashes_and_selects_on_validation(self):
        data = self.root/'data'
        generate(data, 42, dict.fromkeys(SPLITS, 5))
        report = evaluate(data, self.root/'result')
        self.assertEqual(report['validation']['auto_fp']['fn'], 0)
        self.assertEqual(report['test']['auto_fp']['threshold'], report['validation']['auto_fp']['threshold'])
        with (data/'test.csv').open('a') as fp:
            fp.write('\n')
        with self.assertRaisesRegex(ValueError, 'checksum'):
            evaluate(data, self.root/'invalid')
