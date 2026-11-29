"""Новая установка не должна требовать заранее обученной модели."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

FILE = Path(__file__).resolve().parents[1] / 'tools/ssh_cycle_entrypoint.py'


class CycleEntrypointTests(unittest.TestCase):
    def test_feature_only_without_model(self):
        calls = []
        features = types.ModuleType('ssh_features')
        features.get_client = lambda: types.SimpleNamespace(close=lambda: calls.append('close'))
        features.execute = lambda client, params: calls.append(('features', params.write))
        workflow = types.ModuleType('ssh_workflow_cycle')
        workflow.DEFAULT_STORE = '/nonexistent/active'
        workflow.current_version = lambda path: None
        workflow.parse_args = lambda args: calls.append('parse')
        workflow.cycle = lambda client, args: calls.append('inference')
        with mock.patch.dict(sys.modules, {'ssh_features': features,
                                           'ssh_workflow_cycle': workflow}):
            spec = importlib.util.spec_from_file_location('ssh_cycle_entrypoint_test', FILE)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.main()
        self.assertIn(('features', True), calls)
        self.assertNotIn('inference', calls)
        self.assertEqual(calls[-1], 'close')


if __name__ == '__main__':
    unittest.main()
