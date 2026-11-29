import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MOD = ROOT / 'tools' / 'installer.py'
spec = importlib.util.spec_from_file_location('install_module', MOD)
module = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = module
spec.loader.exec_module(module)


class InstallerTests(unittest.TestCase):
    def test_https_valid(self):
        self.assertEqual(module.parse_indexer_url('https://192.168.56.117:9200', is_server=True),
                         ('https://192.168.56.117:9200', '192.168.56.117'))

    def test_bad_address_rejected(self):
        for value in ('http://indexer:9200', 'https://x:9200/path',
                      'https://root:pass@x:9200', 'https://a.com:9999',
                      'https://x:9200?token=abc', 'https://x:xyz'):
            with self.subTest(value=value), self.assertRaises(module.InstallationError):
                module.parse_indexer_url(value, is_server=True)

    def test_portal_accepts_nonstandard_port(self):
        self.assertEqual(module.parse_indexer_url('https://example.net:9443', is_server=False)[0],
                         'https://example.net:9443')

    def test_env_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'config.env'
            p.write_text('# test\nSOCML_WAZUH_USER=analyst\nSOCML_WAZUH_URL=https://x:9200\n', encoding='utf-8')
            self.assertEqual(module.parse_env(p)['SOCML_WAZUH_USER'], 'analyst')

    def test_backup_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / 'a.txt'
            new = Path(tmp) / 'new.txt'
            first.write_text('before')
            class TestBackup(module.Backup):
                def __init__(self):
                    self.path = Path(tmp) / 'backup'
                    self.path.mkdir()
                    self.saved = {}
            back = TestBackup()
            back.write(first, 'after')
            back.write(new, 'created')
            self.assertEqual(first.read_text(), 'after')
            back.rollback()
            self.assertEqual(first.read_text(), 'before')
            self.assertFalse(new.exists())

    def test_password_not_in_config(self):
        # Конфигурационные файлы содержат только путь к закрытому файлу с паролем.
        text = MOD.read_text(encoding='utf-8')
        self.assertIn('SOCML_INDEXER_PASSWORD_FILE', text)
        self.assertIn('LoadCredential', (ROOT / 'portal/systemd/soc-ml-portal.service').read_text())
        self.assertNotIn('PASSWORD=', (ROOT / 'systemd/soc-ml-shadow.service').read_text())

    def test_source_checks(self):
        self.assertTrue(module.check_repo('portal'))
        self.assertTrue(module.check_repo('server'))


if __name__ == '__main__':
    unittest.main()
