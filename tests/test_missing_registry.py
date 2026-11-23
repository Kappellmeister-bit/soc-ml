"""Regression: scheduled --execute must be a no-op without the model registry."""
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HOTFIX = Path(__file__).resolve().parents[1]
SRC = Path(os.environ.get('SOCML_ML_SCRIPTS', str(Path(__file__).resolve().parents[1] / 'ml')))
sys.path.insert(0, str(HOTFIX / 'ml'))
sys.path.insert(1, str(SRC))
# Local QA: other P0 modules are in the original workflow bundle. On VM they
# are already installed into SOCML_ML_SCRIPTS.
BASE_P0 = Path(str(Path(__file__).resolve().parents[1] / 'ml'))
if BASE_P0.is_dir():
    sys.path.insert(2, str(BASE_P0))
try:
    import opensearchpy
except ImportError:
    fake=types.ModuleType('opensearchpy')
    fake.ConflictError=type('ConflictError', (Exception,), {})
    fake.OpenSearch=object
    fake.helpers=types.SimpleNamespace(scan=lambda *a, **kw: None)
    sys.modules['opensearchpy']=fake

import ssh_feedback_worker as worker

class WorkerMissingRegistry(unittest.TestCase):
    def test_execute_with_missing_registry_no_connect_or_side_effect(self):
        with tempfile.TemporaryDirectory() as td:
            registry=Path(td)/'missing-registry'
            export=Path(td)/'missing-output'
            with patch.object(worker.ssh_features, 'get_client') as connect:
                result=worker.run(SimpleNamespace(store=str(registry), output_dir=str(export),
                                                 max_records=100, execute=True))
            self.assertEqual(result['status'],'no_active_model')
            self.assertFalse(registry.exists())
            self.assertFalse(export.exists())
            connect.assert_not_called()
    def test_execute_with_empty_registry_no_connect(self):
        with tempfile.TemporaryDirectory() as td:
            registry=Path(td)/'registry'
            registry.mkdir()
            with patch.object(worker.ssh_features, 'get_client') as connect:
                result=worker.run(SimpleNamespace(store=str(registry),output_dir=td,
                                                 max_records=100,execute=True))
            self.assertEqual(result['status'],'no_active_model')
            connect.assert_not_called()
