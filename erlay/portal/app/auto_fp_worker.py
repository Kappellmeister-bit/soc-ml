"""Background auto-FP application to approved SSH predictions, once per portal worker.

New predictions only, no retroactive relabeling, no training-grade verification.
No effect when all toggles are disabled, including on a fresh installation.
"""

from __future__ import annotations

import hashlib
import logging
import math
from datetime import datetime, timezone

from . import auto_fp
from .wazuh_repository import PREDICTION_INDEX, REVIEW_INDEX, WazuhError

LOG = logging.getLogger(__name__)
MAX_SCANNED = 5000


def _search_eligible_predictions(repo, model_version: str, since: str):
    """Paginate, rather than silently dropping predictions beyond the first page."""
    cursor = None
    count = 0
    while True:
        query = {
            'size': 200,
            '_source': ['wazuh_doc_id', 'model_version', 'attack_probability',
                        'predicted_attack', 'timestamp', 'feature_version', 'feature_doc_id'],
            'query': {'bool': {'filter': [
                {'term': {'model_version': model_version}},
                {'term': {'feature_version': 'v3'}},
                {'range': {'timestamp': {'gte': since}}},
            ]}},
            'sort': [{'timestamp': {'order': 'asc'}},
                     {'feature_doc_id': {'order': 'asc'}}],
        }
        if cursor is not None:
            query['search_after'] = cursor
        response = repo._request(f'/{PREDICTION_INDEX}/_search', body=query)
        hits = response.get('hits', {}).get('hits', [])
        for hit in hits:
            count += 1
            if count > MAX_SCANNED:
                raise RuntimeError('Больше 5000 прогнозов с момента активации: требуется отдельная обработка')
            yield hit.get('_source') or {}
        if len(hits) < 200:
            return
        cursor = hits[-1].get('sort')
        if not cursor:
            raise WazuhError('Indexer не вернул search_after')


def _numeric_score(row):
    try:
        score = float(row.get('attack_probability'))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(score) or not 0 <= score <= 1:
        return None
    return score


def _create_auto_fp(repo, row, policy, state, *, now=None, policy_path=None):
    settings = policy['types']['ssh_bruteforce_alert']
    score = _numeric_score(row)
    if score is None or score >= settings['threshold']:
        return False
    if not settings['enabled'] or row.get('model_version') != state['model_version']:
        return False
    if row.get('feature_version') != 'v3' or not isinstance(row.get('predicted_attack'), bool):
        return False
    try:
        if not auto_fp.is_new_prediction(row.get('timestamp'), settings['enabled_since']):
            return False
    except auto_fp.PolicyError:
        return False
    alert_id = row.get('wazuh_doc_id')
    if not isinstance(alert_id, str) or not alert_id:
        return False
    # Same lock as manual review on this portal process; deterministic _create
    # protects against duplicate inserts when the worker restarts.
    with repo._lock:
        latest_policy = auto_fp.load(policy_path or auto_fp.POLICY_PATH)
        if latest_policy["revision"] != policy["revision"]:
            return False
        alert = repo.get_alert(alert_id)
        if not alert or alert['history'] or alert['rule_id'] not in ('5712', '5763'):
            return False
        try:
            if not auto_fp.is_new_prediction(alert.get('timestamp_sort'), settings['enabled_since']):
                return False
        except auto_fp.PolicyError:
            return False
        if alert['model_mode'] != 'approved':
            return False
        current = alert.get('prediction') or {}
        live_score = _numeric_score(current)
        if (current.get('model_version') != state['model_version'] or live_score is None
                or abs(live_score - score) > 1e-12 or current.get('timestamp') != row.get('timestamp')):
            return False
        stamp = now or datetime.now(timezone.utc).isoformat(timespec='microseconds')
        doc_id = 'afp-' + hashlib.sha256(
            (alert['wazuh_index'] + '\0' + alert_id).encode('utf-8')).hexdigest()[:32]
        payload = {
            'wazuh_alert_id': alert['wazuh_id'],
            'wazuh_doc_id': alert_id,
            'wazuh_index': alert['wazuh_index'],
            'verdict': 'fp',
            'note': 'Классифицировано автоматически',
            'reviewer': 'SOC-ML',
            'reviewed_at': datetime.fromisoformat(stamp.replace('Z', '+00:00')).strftime('%Y-%m-%d %H:%M:%S UTC'),
            'created_at': stamp,
            'training_status': 'unverified',
            'origin': 'auto_ml',
            'model_version': state['model_version'],
            'model_score': score,
            'auto_threshold': settings['threshold'],
            'event_type': 'ssh_bruteforce_alert',
            'policy_revision': policy['revision'],
            'prediction_timestamp': row['timestamp'],
        }
        # Safe even if another instance already created the same deterministic document.
        try:
            repo._append_review(payload, event_id=doc_id)
        except WazuhError as exc:
            if 'HTTP 409' in str(exc):
                return False
            raise
        return True


def run_once(repo, *, policy_path=None):
    policy = auto_fp.load(policy_path or auto_fp.POLICY_PATH)
    if not any(value['enabled'] for value in policy['types'].values()):
        return {'status': 'disabled', 'created': 0}
    ssh = policy['types']['ssh_bruteforce_alert']
    if not ssh['enabled']:
        return {'status': 'unsupported_disabled', 'created': 0}
    state = repo._runtime_state()
    if state['mode'] != 'approved':
        return {'status': 'no_approved_model', 'created': 0}
    created = 0
    scanned = 0
    # Keep the policy snapshot consistent during each poll; subsequent changes
    # will rearm the policy and apply to future predictions only.
    for row in _search_eligible_predictions(repo, state['model_version'], ssh['enabled_since']):
        scanned += 1
        # Re-read configuration before writing, so disabling a toggle stops writes.
        current = auto_fp.load(policy_path or auto_fp.POLICY_PATH)
        if current['revision'] != policy['revision'] or not current['types']['ssh_bruteforce_alert']['enabled']:
            return {'status': 'policy_changed', 'created': created, 'scanned': scanned}
        if _create_auto_fp(repo, row, policy, state, policy_path=policy_path):
            created += 1
    return {'status': 'ok', 'created': created, 'scanned': scanned}
