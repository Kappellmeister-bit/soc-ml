"""Проверки сохранения существующих индексов без подключения к сети."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MOD = ROOT / 'tools/indexer_setup.py'


def load_module():
    # Модуль схем требует opensearch-py; для проверок индексов достаточно интерфейса.
    fake = types.ModuleType('opensearchpy')
    fake.OpenSearch = type('OpenSearch', (), {})
    fake.ConflictError = type('ConflictError', (Exception,), {})
    helpers = types.ModuleType('opensearchpy.helpers')
    helpers.scan = lambda *a, **k: iter(())
    fake.helpers = helpers
    with mock.patch.dict(sys.modules, {'opensearchpy': fake, 'opensearchpy.helpers': helpers}):
        spec = importlib.util.spec_from_file_location('setup_indexer_test', MOD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


class FakeIndices:
    def __init__(self):
        self.mapping = {}
        self.writes = []
    def exists(self, index):
        return index in self.mapping
    def create(self, index, body):
        self.mapping[index] = dict(body['mappings'])
        self.writes.append(('create', index))
    def get_mapping(self, index):
        return {index: {'mappings': self.mapping[index]}}
    def put_mapping(self, index, body):
        self.mapping[index]['properties'].update(body['properties'])
        self.writes.append(('add', index))


class IndexerSetupTests(unittest.TestCase):
    def test_create_idempotent(self):
        mod = load_module()
        idx = FakeIndices()
        self.assertIn('review_event_id', mod.definitions()['soc-ml-labels-v1']['mappings']['properties'])
        for name, mapping in mod.definitions().items():
            client = type('Client', (), {'indices': idx})()
            self.assertEqual(mod.ensure_index(client, name, mapping), 'created')
            self.assertEqual(mod.ensure_index(client, name, mapping), 'existing')
        self.assertEqual(len(idx.writes), len(mod.definitions()))

    def test_add_review_fields_non_destructive(self):
        mod = load_module()
        idx = FakeIndices()
        name = mod.REVIEW_INDEX
        idx.mapping[name] = {'dynamic': 'strict', 'properties': {
            'verdict': {'type': 'keyword'}}}
        client = type('Client', (), {'indices': idx})()
        self.assertEqual(mod.ensure_index(client, name, mod.definitions()[name]), 'updated')
        self.assertEqual(idx.mapping[name]['properties']['verdict']['type'], 'keyword')
        self.assertIn('policy_revision', idx.mapping[name]['properties'])

    def test_conflict_blocks_change(self):
        mod = load_module()
        idx = FakeIndices()
        name = mod.REVIEW_INDEX
        idx.mapping[name] = {'dynamic': 'strict', 'properties': {
            'verdict': {'type': 'integer'}}}
        client = type('Client', (), {'indices': idx})()
        with self.assertRaises(RuntimeError):
            mod.ensure_index(client, name, mod.definitions()[name])
        self.assertEqual(idx.writes, [])


if __name__ == '__main__':
    unittest.main()
