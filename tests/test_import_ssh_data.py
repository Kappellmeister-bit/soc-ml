import json
from datetime import datetime, timezone
from pathlib import Path
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experiments.import_ssh_data import prepare, stamp


class ImportTests(unittest.TestCase):
    def test_select_fresh_update_groups_and_preserve_provenance(self):
        data = Path(__file__).resolve().parents[1] / 'experiments/sample_data'
        now = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
        idx = 'wazuh-alerts-4.x-2026.11.30'
        with self.assertRaises(ValueError):
            prepare(data, idx, 'demo', 1, now, split='test')
        with self.assertRaises(ValueError):
            prepare(data, idx, 'demo', 1, now, age_seconds=-1)

    def test_distinct_update_splits_and_fresh_timestamps(self):
        import tempfile
        from experiments.generate_ssh_data import generate, SPLITS
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'data'
            generate(data, 42, dict.fromkeys(SPLITS, 12))
            now = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
            idx = 'wazuh-alerts-4.x-2026.11.30'
            a, ma, _ = prepare(data, idx, 'demo-a', 1, now)
            b, mb, _ = prepare(data, idx, 'demo-b', 1, now, split='update_2', age_seconds=0)
            self.assertTrue(set(r['dataset_group'] for r in ma).isdisjoint(r['dataset_group'] for r in mb))
            self.assertEqual({r['label'] for r in mb}, {0, 1})
            self.assertEqual(max(stamp(r['timestamp']) for r in mb), now)
            self.assertTrue(all(x['_op_type'] == 'create' and x['_index'] == idx for x in a+b))
            self.assertTrue(all(x['_id'].startswith('socml-syn-demo-b-') for x in b))
            self.assertTrue(all(r['split'] == 'update_2' and r['label_source'] == 'synthetic_scenario' for r in mb))
