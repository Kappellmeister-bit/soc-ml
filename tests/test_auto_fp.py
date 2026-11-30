import copy
import json
import math
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'portal'))
from app import auto_fp, auto_fp_worker


class FakeRepo:
    def __init__(self, state='approved', *, rows=None, history=None):
        self._lock = threading.Lock()
        self.state = {'mode': state, 'model_version': 'v0001' if state == 'approved' else 'prototype-v3-0002'}
        self.rows = rows or []
        self.history = history or []
        self.created = []
        self.requests = 0
        self.alert = {
            'wazuh_id': '123.456', 'wazuh_index': 'wazuh-alerts-test',
            'id': 'doc1', 'rule_id': '5712', 'model_mode': state,
            'timestamp_sort': '2026-11-24T15:00:10+00:00',
            'prediction': self.rows[0] if self.rows else None,
            'history': self.history,
        }

    def _runtime_state(self):
        return self.state

    def _request(self, path, body=None):
        self.requests += 1
        if '/soc-ml-predictions-v1/_search' not in path:
            raise AssertionError(path)
        filters = body['query']['bool']['filter']
        assert any('term' in f and f['term'].get('model_version') == 'v0001' for f in filters)
        if body.get('search_after'):
            return {'hits': {'hits': []}}
        return {'hits': {'hits': [{'_source': row} for row in self.rows]}}

    def get_alert(self, alert_id):
        if alert_id != 'doc1':
            return None
        return self.alert

    def _append_review(self, entry, event_id=None):
        record = dict(entry)
        record['review_event_id'] = event_id
        self.created.append(record)
        self.alert['history'].append(record)
        return event_id


def row(score=0.1, *, timestamp='2026-11-24T15:01:00+00:00'):
    return {'wazuh_doc_id': 'doc1', 'model_version': 'v0001',
            'feature_doc_id': 'fid1', 'feature_version': 'v3',
            'predicted_attack': score >= 0.5, 'attack_probability': score, 'threshold': 0.5,
            'timestamp': timestamp}


def enabled_policy(threshold=0.3):
    return auto_fp.update(auto_fp.default_policy(), {
        'ssh_bruteforce_alert': {'enabled': True, 'threshold': threshold},
        'port_scan_alert': {'enabled': False, 'threshold': 0.2},
        'dos_alert': {'enabled': False, 'threshold': 0.2},
    }, now='2026-11-24T15:00:00+00:00')


class PolicyTests(unittest.TestCase):
    def test_default_all_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            p = auto_fp.load(Path(d) / 'none.json')
            self.assertFalse(any(v['enabled'] for v in p['types'].values()))

    def test_roundtrip_atomic_mode_600(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'policy.json'
            obj = enabled_policy()
            auto_fp.save(obj, p)
            self.assertEqual(auto_fp.load(p), obj)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_no_corrupted_policy_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'p.json'; p.write_text('{invalid')
            with self.assertRaises(auto_fp.PolicyError):
                auto_fp.load(p)

    def test_unsupported_cannot_enable(self):
        p = enabled_policy()
        p['types']['port_scan_alert']['enabled'] = True
        p['types']['port_scan_alert']['enabled_since'] = '2026-11-24T15:00:00+00:00'
        with self.assertRaises(auto_fp.PolicyError):
            auto_fp.validate(p)

    def test_infinite_rejected(self):
        for value in (math.nan, math.inf, -math.inf, -1, 1.1, True):
            p = enabled_policy(); p['types']['ssh_bruteforce_alert']['threshold'] = value
            with self.subTest(value=value), self.assertRaises(auto_fp.PolicyError):
                auto_fp.validate(p)

    def test_threshold_change_rearms(self):
        p = enabled_policy()
        changes = {key: {'enabled': state['enabled'], 'threshold': state['threshold']}
                   for key, state in p['types'].items()}
        changes['ssh_bruteforce_alert']['threshold'] = 0.4
        p2 = auto_fp.update(p, changes, now='2026-11-24T16:00:00+00:00')
        self.assertEqual(p2['types']['ssh_bruteforce_alert']['enabled_since'], '2026-11-24T16:00:00+00:00')
        self.assertFalse(auto_fp.is_new_prediction('2026-11-24T15:59:00+00:00', p2['types']['ssh_bruteforce_alert']['enabled_since']))

    def test_disable_resets_time(self):
        p = enabled_policy()
        changes = {key: {'enabled': False, 'threshold': state['threshold']}
                   for key, state in p['types'].items()}
        p2 = auto_fp.update(p, changes)
        self.assertIsNone(p2['types']['ssh_bruteforce_alert']['enabled_since'])

    def test_token_fail_closed(self):
        with mock.patch.dict('os.environ', {}, clear=True):
            self.assertFalse(auto_fp.verify_admin_token('test'))
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / 'auto_fp_admin_token').write_text('secret')
            with mock.patch.dict('os.environ', {'CREDENTIALS_DIRECTORY': d}):
                self.assertFalse(auto_fp.verify_admin_token('incorrect'))
                self.assertTrue(auto_fp.verify_admin_token('secret'))


class WorkerTests(unittest.TestCase):
    def _run(self, repo, policy):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'policy.json'
            auto_fp.save(policy, path)
            return auto_fp_worker.run_once(repo, policy_path=path)

    def test_disabled_does_not_read_indexer(self):
        repo = FakeRepo(rows=[row()])
        result = self._run(repo, auto_fp.default_policy())
        self.assertEqual(result['status'], 'disabled')
        self.assertEqual(repo.requests, 0)

    def test_prototype_never_creates_review(self):
        repo = FakeRepo(state='prototype', rows=[row()])
        result = self._run(repo, enabled_policy())
        self.assertEqual(result['status'], 'no_approved_model')
        self.assertEqual(repo.created, [])

    def test_low_score_creates_review(self):
        repo = FakeRepo(rows=[row()])
        result = self._run(repo, enabled_policy())
        self.assertEqual(result['created'], 1)
        saved = repo.created[0]
        self.assertEqual(saved['verdict'], 'fp')
        self.assertEqual(saved['origin'], 'auto_ml')
        self.assertEqual(saved['training_status'], 'unverified')
        self.assertEqual(saved['model_version'], 'v0001')
        self.assertEqual(saved['model_score'], 0.1)
        self.assertEqual(saved['auto_threshold'], 0.3)
        self.assertIn('автоматически', saved['note'])

    def test_model_threshold_caps_policy(self):
        for score, expected in [(0.144784, 1), (0.144785, 0), (0.16, 0)]:
            with self.subTest(score=score):
                item = dict(row(score), threshold=0.144785,
                            predicted_attack=score >= 0.144785)
                repo = FakeRepo(rows=[item])
                self.assertEqual(self._run(repo, enabled_policy(0.20))['created'], expected)
                if expected:
                    self.assertEqual(repo.created[0]['auto_threshold'], 0.144785)

    def test_repeat_idempotent(self):
        repo = FakeRepo(rows=[row()])
        p = enabled_policy()
        self.assertEqual(self._run(repo, p)['created'], 1)
        self.assertEqual(self._run(repo, p)['created'], 0)
        self.assertEqual(len(repo.created), 1)

    def test_manual_review_wins(self):
        repo = FakeRepo(rows=[row()], history=[{'verdict': 'tp', 'origin': 'portal'}])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_equal_threshold_not_fp(self):
        repo = FakeRepo(rows=[row(0.3)])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_high_score_not_fp(self):
        repo = FakeRepo(rows=[row(0.9)])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_old_alert_not_retroactive_even_when_scored_now(self):
        repo = FakeRepo(rows=[row()]); repo.alert['timestamp_sort'] = '2026-11-24T14:59:00+00:00'
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_old_prediction_not_retroactive(self):
        repo = FakeRepo(rows=[row(timestamp='2026-11-24T14:59:00+00:00')])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_model_mismatch_not_fp(self):
        bad = row(); bad['model_version'] = 'v0002'
        repo = FakeRepo(rows=[bad])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_live_prediction_disagrees(self):
        repo = FakeRepo(rows=[row()]); repo.alert['prediction'] = row(0.45)
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_invalid_score_not_fp(self):
        repo = FakeRepo(rows=[row(float('nan'))])
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_wrong_wazuh_rule_not_fp(self):
        repo = FakeRepo(rows=[row()]); repo.alert['rule_id'] = '5706'
        self.assertEqual(self._run(repo, enabled_policy())['created'], 0)

    def test_policy_changed_within_scan(self):
        repo = FakeRepo(rows=[row()])
        policy = enabled_policy()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'policy.json'; auto_fp.save(policy, p)
            old = repo._request
            def swap(*args, **kwargs):
                result = old(*args, **kwargs)
                changed = copy.deepcopy(policy)
                changed['revision'] = 'changed'
                auto_fp.save(changed, p)
                return result
            repo._request = swap
            self.assertEqual(auto_fp_worker.run_once(repo, policy_path=p)['status'], 'policy_changed')
            self.assertEqual(repo.created, [])


class TemplateAndRouteTests(unittest.TestCase):
    def test_templates_include_auto_marker(self):
        t = Path(__file__).resolve().parents[1] / 'portal/app/templates'
        for name in ('alerts.html', 'detail.html'):
            self.assertIn('Классифицировано автоматически', (t / name).read_text())

    def test_settings_route_requires_csrf(self):
        import importlib.util
        if importlib.util.find_spec("httpx") is None:
            self.skipTest("httpx отсутствует; браузерный smoke-тест выполняется после установки")
        from fastapi.testclient import TestClient
        with mock.patch('app.wazuh_repository.WazuhRepository', return_value=FakeRepo()):
            from app import main
        with tempfile.TemporaryDirectory() as d, mock.patch.object(auto_fp, 'POLICY_PATH', Path(d) / 'policy.json'), mock.patch.object(main, 'repo', FakeRepo()):
            with TestClient(main.app) as client:
                r = client.get('/settings/auto-fp')
                self.assertEqual(r.status_code, 200)
                self.assertIn('SSH Brute Force', r.text)
                self.assertIn('Port Scan', r.text)
                self.assertIn('DoS', r.text)
                self.assertNotIn('admin_token', r.text)
                csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
                data = {'csrf': csrf, 'ssh_threshold': '0.25',
                        'scan_threshold': '0.2', 'dos_threshold': '0.2'}
                self.assertEqual(client.post('/settings/auto-fp', data=data, follow_redirects=False).status_code, 303)
                self.assertTrue((Path(d) / 'policy.json').exists())
                data['csrf'] = 'wrong'
                self.assertEqual(client.post('/settings/auto-fp', data=data, follow_redirects=False).status_code, 403)

    def test_settings_save_disabled(self):
        import importlib.util
        if importlib.util.find_spec("httpx") is None:
            self.skipTest("httpx отсутствует; браузерный smoke-тест выполняется после установки")
        from fastapi.testclient import TestClient
        with mock.patch('app.wazuh_repository.WazuhRepository', return_value=FakeRepo()):
            from app import main
        with tempfile.TemporaryDirectory() as d, mock.patch.object(auto_fp, 'POLICY_PATH', Path(d) / 'policy.json'), mock.patch.object(auto_fp, 'verify_admin_token', return_value=True), mock.patch.object(main, 'repo', FakeRepo()):
            with TestClient(main.app) as client:
                r = client.get('/settings/auto-fp')
                csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
                data = {'csrf': csrf, 'admin_token': 'good', 'ssh_threshold': '0.15',
                        'scan_threshold': '0.35', 'dos_threshold': '0.05'}
                response = client.post('/settings/auto-fp', data=data, follow_redirects=False)
                self.assertEqual(response.status_code, 303)
                values = auto_fp.load(Path(d) / 'policy.json')
                self.assertEqual(values['types']['port_scan_alert']['threshold'], 0.35)
                self.assertFalse(any(i['enabled'] for i in values['types'].values()))


if __name__ == '__main__':
    unittest.main()

class MappingTests(unittest.TestCase):
    def _module(self):
        import importlib.util
        file = Path(__file__).resolve().parents[1] / 'tools/auto_fp/prepare_review_mapping.py'
        spec = importlib.util.spec_from_file_location('review_mapping_auto', file)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_mapping_dry_run(self):
        mod = self._module()
        class Indices:
            def __init__(self):
                self.mapping = {'dynamic': 'strict', 'properties': {}}
                self.put_calls = []
            def exists(self, index): return True
            def get_mapping(self, index): return {index: {'mappings': self.mapping}}
            def put_mapping(self, index, body):
                self.put_calls.append(body)
                self.mapping['properties'].update(body['properties'])
        idx = Indices()
        client = type('Fake', (), {'indices': idx})()
        self.assertEqual(mod.prepare(client, write=False), len(mod.FIELDS))
        self.assertEqual(idx.put_calls, [])
        self.assertEqual(mod.prepare(client, write=True), len(mod.FIELDS))
        self.assertEqual(mod.prepare(client, write=False), 0)

    def test_mapping_conflict_refused(self):
        mod = self._module()
        class Indices:
            def exists(self, index): return True
            def get_mapping(self, index):
                return {index: {'mappings': {'dynamic': 'strict', 'properties': {
                    'model_score': {'type': 'keyword'}}}}}
            def put_mapping(self, index, body):
                raise AssertionError('Must not write')
        client = type('Fake', (), {'indices': Indices()})()
        with self.assertRaises(RuntimeError):
            mod.prepare(client, write=True)
