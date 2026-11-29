"""Регрессия: UI меняет подписи, а не значения и API."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'portal/app'
sys.path.insert(0, str(ROOT.parent))

class VerdictTerminology(unittest.TestCase):
    def test_labels_visible_and_old_labels_absent(self):
        for name in ('alerts.html', 'detail.html'):
            text = (ROOT / 'templates' / name).read_text(encoding='utf-8')
            self.assertIn('Инцидент', text)
            self.assertIn('Ложное срабатывание', text)
            self.assertNotIn('Ложная тревога', text)
            self.assertNotIn('Атака подтверждена', text)
        analytics = (ROOT / 'templates/analytics.html').read_text(encoding='utf-8')
        self.assertIn('Инциденты', analytics)
        self.assertIn('Ложные срабатывания', analytics)

    def test_stored_values_unchanged(self):
        detail = (ROOT / 'templates/detail.html').read_text(encoding='utf-8')
        self.assertIn('name="verdict" value="tp"', detail)
        self.assertIn('name="verdict" value="fp"', detail)
        alerts = (ROOT / 'templates/alerts.html').read_text(encoding='utf-8')
        self.assertIn("('tp','Инцидент')", alerts)
        self.assertIn("('fp','Ложное срабатывание')", alerts)
        code = (ROOT / 'wazuh_repository.py').read_text(encoding='utf-8')
        self.assertRegex(code, r"_ALLOWED\s*=\s*\{'tp', 'fp', 'uncertain'\}")

    def test_route_exists_and_worker_disabled_by_default(self):
        code = (ROOT / 'main.py').read_text(encoding='utf-8')
        self.assertIn('@app.get("/settings/auto-fp")', code)
        from app import auto_fp
        policy = auto_fp.default_policy()
        self.assertFalse(any(x['enabled'] for x in policy['types'].values()))

if __name__ == '__main__':
    unittest.main()
