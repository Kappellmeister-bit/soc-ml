"""Изолированные тесты совместимости с API ssh_labels.py из soc-ml-01."""
import copy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
ML_SNAPSHOT = Path(__file__).resolve().parents[2] / '_ml_snapshot_20261123' / 'files' / 'ml'
# For standalone bundle, use provided snapshot only if accessible (see README for local test).
if ML_SNAPSHOT.is_dir():
    sys.path.insert(0, str(ML_SNAPSHOT))
sys.path.insert(0, str(ROOT / 'ml'))

try:
    import ssh_review_verify as bridge
except ImportError:
    bridge = None


class FakeIndices:
    def __init__(self):
        self.mapping = {"dynamic": "strict", "properties": {"verdict": {"type": "keyword"}}}
        self.writes = 0
    def exists(self, index):
        return index == 'soc-ml-labels-v1'
    def get_mapping(self, index):
        return {index: {"mappings": copy.deepcopy(self.mapping)}}
    def put_mapping(self, index, body):
        self.writes += 1
        self.mapping['properties'].update(body['properties'])


class FakeClient:
    def __init__(self):
        self.indices = FakeIndices()
        self.label_docs = {}
        self.writes = 0
        self.review = {
            '_id': 'review-001',
            '_source': {
                'review_event_id': 'review-001',
                'wazuh_doc_id': 'wazuh-doc-001',
                'wazuh_index': 'wazuh-alerts-4.x-2026.11.23',
                'verdict': 'tp', 'origin': 'portal', 'training_status': 'unverified',
            },
        }
        self.feature = {
            '_id': 'feature-001',
            '_source': {
                'wazuh_doc_id': 'wazuh-doc-001',
                'wazuh_index': 'wazuh-alerts-4.x-2026.11.23',
                'event_type': 'ssh_bruteforce_alert', 'feature_version': 'v3',
                'agent_name': 'soc-lab-01', 'agent_id': '002',
                'source_ip': '192.0.2.10', 'rule_id': '5712',
                'features': {
                    'failure_events': 7, 'unique_accounts': 1,
                    'distinct_source_ports': 5, 'events_per_minute': 3.5,
                    'max_events_10s': 4, 'event_span_seconds': 30,
                    'missing_port_events': 0, 'prior_failures_24h': 8,
                    'prior_successes_24h': 0, 'prior_distinct_accounts_24h': 1,
                    'prior_bruteforce_alerts_7d': 0, 'source_context_known': 0,
                    'known_automation_source': 0, 'is_password_failure_alert': 0,
                },
            },
        }
        self.alert = {
            '_id': 'wazuh-doc-001', '_index': 'wazuh-alerts-4.x-2026.11.23',
            '_source': {'id': 'test-001', 'rule': {'id': '5712'},
                        'agent': {'id': '002'}, 'data': {'srcip': '192.0.2.10'}},
        }
    def search(self, index, body):
        if index == 'soc-ml-reviews-v1':
            return {'hits': {'hits': [self.review]}}
        if index == 'soc-ml-features-v3':
            return {'hits': {'hits': [self.feature]}}
        if index == 'wazuh-alerts-*':
            return {'hits': {'hits': [self.alert]}}
        raise AssertionError(index)
    def exists(self, index, id):
        return id in self.label_docs
    def index(self, index, id, body, op_type, refresh):
        assert op_type == 'create'
        assert id not in self.label_docs
        self.label_docs[id] = copy.deepcopy(body)
        self.writes += 1
    def get(self, index, id):
        return {'_source': self.label_docs[id]}


def args(**changes):
    base = dict(alert_id='wazuh-doc-001', review_id='review-001', verdict='tp',
                source_type='controlled_attack',
                evidence='Подтверждённый контролируемый тест и журнал запуска',
                verified_by='operator-01', allow_training=False, write=False)
    base.update(changes)
    return SimpleNamespace(**base)


@unittest.skipIf(bridge is None, 'requires ssh_labels.py from ML snapshot alongside patch')
class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()

    def test_read_only_preview(self):
        self.assertFalse(bridge.verify(self.client, args()))
        self.assertEqual(self.client.writes, 0)

    def test_additive_mapping(self):
        self.assertFalse(bridge.prepare_mapping(self.client, False))
        self.assertEqual(self.client.indices.writes, 0)
        self.assertTrue(bridge.prepare_mapping(self.client, True))
        self.assertEqual(self.client.indices.writes, 1)
        self.assertFalse(bridge.prepare_mapping(self.client, True))
        self.assertEqual(self.client.indices.writes, 1)

    def test_verified_review_is_idempotent(self):
        bridge.prepare_mapping(self.client, True)
        self.assertTrue(bridge.verify(self.client, args(write=True)))
        self.assertFalse(bridge.verify(self.client, args(write=True)))
        self.assertEqual(self.client.writes, 1)
        label = next(iter(self.client.label_docs.values()))
        self.assertEqual(label['review_event_id'], 'review-001')
        self.assertEqual(label['training_eligible'], False)
        self.assertEqual(label['training_status'], 'verified')

    def test_reject_stale_review(self):
        with self.assertRaisesRegex(ValueError, 'не последний'):
            bridge.verify(self.client, args(review_id='review-000'))
        self.assertEqual(self.client.writes, 0)

    def test_reject_uncertain(self):
        self.client.review['_source']['verdict'] = 'uncertain'
        with self.assertRaises(ValueError):
            bridge.verify(self.client, args())

    def test_reject_mismatched_wazuh_index(self):
        self.client.review['_source']['wazuh_index'] = 'wazuh-alerts-WRONG'
        with self.assertRaisesRegex(ValueError, 'Wazuh _index'):
            bridge.verify(self.client, args())

    def test_controlled_labels_cannot_train(self):
        with self.assertRaisesRegex(ValueError, 'Контролируемые'):
            bridge.verify(self.client, args(allow_training=True))

    def test_observed_requires_explicit_training_permission(self):
        result = bridge.build_label(self.client, alert_id='wazuh-doc-001',
            review_id='review-001', verdict='tp', source_type='observed_attack',
            evidence='Независимое наблюдение подтверждено протоколом исследования',
            verified_by='operator-01', allow_training=False)
        self.assertFalse(result[1]['training_eligible'])
        result = bridge.build_label(self.client, alert_id='wazuh-doc-001',
            review_id='review-001', verdict='tp', source_type='observed_attack',
            evidence='Независимое наблюдение подтверждено протоколом исследования',
            verified_by='operator-01', allow_training=True)
        self.assertTrue(result[1]['training_eligible'])

    def test_same_review_cannot_be_relabelled_silently(self):
        bridge.prepare_mapping(self.client, True)
        self.assertTrue(bridge.verify(self.client, args(write=True)))
        with self.assertRaisesRegex(ValueError, 'другими параметрами'):
            bridge.verify(self.client, args(write=True,
                evidence='Здесь используется другое доказательство корректности метки'))
        self.assertEqual(self.client.writes, 1)

    def test_mismatch_alert_source(self):
        self.client.alert['_source']['agent']['id'] = '999'
        with self.assertRaisesRegex(ValueError, 'не совпадает'):
            bridge.verify(self.client, args())


if __name__ == '__main__':
    unittest.main()
