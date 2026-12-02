# Работа с Indexer
import base64
import json
import logging
import os
import re
import secrets
import ssl
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener


_ALLOWED = {'tp', 'fp', 'uncertain'}
_SAFE_ID = re.compile(r'^[A-Za-z0-9_-]{1,160}$')
REVIEW_INDEX = 'soc-ml-reviews-v1'
PREDICTION_INDEX = 'soc-ml-predictions-v1'
RUNTIME_INDEX = 'soc-ml-runtime-v1'
RUNTIME_ID = 'ssh-v3'
NETWORK_RULES = {'100510': 'port_scan', '100511': 'dos'}


class WazuhError(RuntimeError):
    pass


class WazuhRepository:
    def __init__(self):
        self.endpoint = os.environ.get('SOCML_WAZUH_URL', '').rstrip('/')
        self.username = os.environ.get('SOCML_WAZUH_USER', 'socml-portal-reader')
        ca_path = os.environ.get('SOCML_WAZUH_CA', '/etc/soc-ml-portal/root-ca.pem')
        if not self.endpoint.startswith('https://'):
            raise RuntimeError('Для SOCML_WAZUH_URL необходим HTTPS')
        cred_dir = os.environ.get('CREDENTIALS_DIRECTORY')
        if not cred_dir:
            raise RuntimeError('Не задан каталог учётных данных CREDENTIALS_DIRECTORY')
        password = (Path(cred_dir) / 'indexer_password').read_text(encoding='utf-8').strip()
        if not password:
            raise RuntimeError('Пароль Indexer пуст')
        self.auth_header = 'Basic ' + base64.b64encode(f'{self.username}:{password}'.encode()).decode('ascii')
        context = ssl.create_default_context(cafile=ca_path)
        # Проверка сертификата CA
        context.check_hostname = False
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        rules = os.environ.get('SOCML_WAZUH_RULES', '5712,5763,100510,100511').split(',')
        self.rules = [r.strip() for r in rules if r.strip().isdigit()]
        if not self.rules:
            raise RuntimeError('Не указаны корректные номера правил')
        self.agent = os.environ.get('SOCML_WAZUH_AGENT', '').strip()
        self.days = min(365, max(1, int(os.environ.get('SOCML_WAZUH_DAYS', '30'))))
        self.limit = min(500, max(1, int(os.environ.get('SOCML_WAZUH_LIMIT', '200'))))
        self._lock = threading.Lock()

    def _request(self, path, *, body=None, method='POST'):
        headers = {'Authorization': self.auth_header}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        req = Request(self.endpoint + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as response:
                return json.load(response)
        except HTTPError as exc:
            # Обработка ошибки Indexer
            raise WazuhError(f'Ошибка Indexer HTTP {exc.code} on {method} {path.split("?")[0]}') from exc
        except (URLError, OSError, ValueError, ssl.SSLError) as exc:
            raise WazuhError('Нет соединения с Indexer или ошибка TLS/JSON') from exc

    def _search(self, body):
        response = self._request('/wazuh-alerts-*/_search', body=body)
        if 'error' in response:
            raise WazuhError('Ошибка поиска в Wazuh Indexer')
        return response.get('hits', {}).get('hits', [])

    def _filters(self):
        clauses = [{'terms': {'rule.id': self.rules}}]
        if self.agent:
            clauses.append({'term': {'agent.name': self.agent}})
        return clauses

    def ping(self):
        self._search({'size': 0, 'query': {'bool': {'filter': self._filters()}}})
        self._request(f'/{REVIEW_INDEX}/_search', body={'size': 0, 'query': {'match_all': {}}})
        return True

    def _runtime_state(self, category=None):
        # Актуальность прогноза
        try:
            runtime_id = category + '-flow-v1' if category else RUNTIME_ID
            schema = 'flow-window-v1' if category else 'v3'
            result = self._request(f'/{RUNTIME_INDEX}/_doc/{runtime_id}', method='GET')
            row = result.get('_source') or {}
            mode = row.get('mode')
            version = row.get('model_version')
            stamp = datetime.fromisoformat(str(row.get('timestamp', '')).replace('Z', '+00:00'))
            age = (datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)).total_seconds()
            if not (-60 <= age <= 15 * 60) or row.get('feature_version') != schema:
                raise ValueError('Expired or invalid model status')
            if mode == 'approved' and re.fullmatch(r'v[0-9]{4}', str(version)):
                return {'mode': mode, 'model_version': version}
            if not category and mode == 'prototype' and re.fullmatch(r'prototype-v3-[0-9]{4}', str(version)):
                return {'mode': mode, 'model_version': version}
        except (WazuhError, ValueError, TypeError, OverflowError) as exc:
            logging.getLogger(__name__).warning('Статус ML недоступен: %s', exc)
        return {'mode': 'unavailable', 'model_version': None}

    def _get_indexer_reviews(self, alert_ids):
        # История решений
        ids = [str(item) for item in alert_ids if item]
        if not ids:
            return {}
        result = {doc_id: [] for doc_id in ids}
        after = None
        processed = 0
        while True:
            query = {
                'size': 500,
                'track_total_hits': False,
                'query': {'terms': {'wazuh_doc_id': ids}},
                'sort': [{'created_at': {'order': 'asc'}}, {'review_event_id': {'order': 'asc'}}],
            }
            if after is not None:
                query['search_after'] = after
            response = self._request(f'/{REVIEW_INDEX}/_search', body=query)
            hits = response.get('hits', {}).get('hits', [])
            for hit in hits:
                source = hit.get('_source', {})
                key = str(source.get('wazuh_doc_id', ''))
                if key in result:
                    result[key].append(source)
            processed += len(hits)
            if len(hits) < 500:
                break
            if processed >= 10000:
                raise WazuhError('Превышен лимит загрузки истории решений')
            after = hits[-1].get('sort')
            if not after:
                raise WazuhError('Indexer не вернул курсор для следующей страницы')
        return result

    def _get_verified_labels(self, alert_ids, reviews):
        # Метка последнего решения
        ids = [str(item) for item in alert_ids if item]
        if not ids:
            return {}
        latest = {}
        cursor = None
        processed = 0
        try:
            while True:
                body = {
                    'size': 500, 'track_total_hits': False,
                    '_source': ['wazuh_doc_id', 'created_at', 'label_event_id',
                                'review_event_id', 'training_status', 'training_eligible',
                                'verdict'],
                    'query': {'terms': {'wazuh_doc_id': ids}},
                    'sort': [{'created_at': {'order': 'desc'}},
                             {'label_event_id': {'order': 'desc'}}],
                }
                if cursor is not None:
                    body['search_after'] = cursor
                answer = self._request('/soc-ml-labels-v1/_search', body=body)
                hits = answer.get('hits', {}).get('hits', [])
                for hit in hits:
                    row = hit.get('_source') or {}
                    alert_id = str(row.get('wazuh_doc_id') or '')
                    if alert_id in ids and alert_id not in latest:
                        latest[alert_id] = row
                processed += len(hits)
                if len(hits) < 500:
                    break
                if processed >= 10000:
                    raise WazuhError('Превышен лимит истории подтверждений')
                cursor = hits[-1].get('sort')
                if not cursor:
                    raise WazuhError('Отсутствует курсор истории подтверждений')
        except WazuhError as exc:
            logging.getLogger(__name__).warning('Статусы подтверждения недоступны: %s', exc)
            return {}
        result = {}
        for alert_id, label in latest.items():
            history = reviews.get(alert_id) or []
            if not history:
                continue
            review = history[-1]
            if (label.get('training_status') == 'verified'
                    and label.get('review_event_id') == review.get('review_event_id')
                    and label.get('verdict') == review.get('verdict')):
                result[alert_id] = {'verified': True,
                                    'training_eligible': label.get('training_eligible') is True}
        return result

    def _get_shadow_predictions(self, alert_ids, model_id):
        # Оценки прототипа
        ids = [str(item) for item in alert_ids if item]
        if not ids:
            return {}
        if not re.fullmatch(r'prototype-v3-[0-9]{4}', model_id):
            logging.getLogger(__name__).warning('Недопустимый идентификатор теневой модели')
            return {}
        predictions = {}
        cursor = None
        processed = 0
        try:
            while True:
                body = {
                    'size': 500,
                    '_source': ['wazuh_doc_id', 'model_id', 'attack_score',
                                'predicted_attack', 'threshold', 'in_training_set',
                                'feature_version', 'prototype', 'validation_status',
                                'timestamp'],
                    'query': {'bool': {'filter': [
                        {'terms': {'wazuh_doc_id': ids}},
                        {'term': {'model_id': model_id}},
                        {'term': {'prototype': True}},
                        {'term': {'validation_status': 'not_validated'}},
                    ]}},
                    'sort': [{'timestamp': {'order': 'desc'}},
                             {'feature_doc_id': {'order': 'asc'}}],
                }
                if cursor is not None:
                    body['search_after'] = cursor
                response = self._request('/soc-ml-prototype-predictions-v1/_search', body=body)
                hits = response.get('hits', {}).get('hits', [])
                for hit in hits:
                    row = hit.get('_source') or {}
                    key = row.get('wazuh_doc_id')
                    if (key not in ids or key in predictions
                            or row.get('feature_version') != 'v3'
                            or row.get('model_id') != model_id
                            or row.get('prototype') is not True
                            or row.get('validation_status') != 'not_validated'
                            or not isinstance(row.get('predicted_attack'), bool)
                            or not isinstance(row.get('in_training_set'), bool)):
                        continue
                    try:
                        score = float(row.get('attack_score'))
                        threshold = float(row.get('threshold'))
                    except (ValueError, TypeError):
                        continue
                    if not (0 <= score <= 1 and 0 < threshold < 1):
                        continue
                    predictions[key] = {
                        'model_id': model_id,
                        'attack_score': score,
                        'threshold': threshold,
                        'predicted_attack': row['predicted_attack'],
                        'in_training_set': row['in_training_set'],
                    }
                processed += len(hits)
                if len(hits) < 500:
                    return predictions
                if processed >= 10000:
                    raise WazuhError('Превышен лимит теневых прогнозов')
                cursor = hits[-1].get('sort')
                if cursor is None:
                    raise WazuhError('Indexer не вернул курсор теневых прогнозов')
        except WazuhError as exc:
            logging.getLogger(__name__).warning('Теневые прогнозы недоступны: %s', exc)
            return {}

    def _get_predictions(self, alert_ids, model_version, category=None):
        ids = [str(value) for value in alert_ids if value]
        if not ids:
            return {}
        result = {}
        cursor = None
        processed = 0
        try:
            while True:
                query = {
                    'size': 500,
                    '_source': ['wazuh_doc_id', 'model_version', 'attack_probability',
                                'predicted_attack', 'threshold', 'timestamp', 'wazuh_index', 'event_type', 'feature_version'],
                    'query': {'bool': {'filter': [
                        {'terms': {'wazuh_doc_id': ids}},
                        {'term': {'model_version': model_version}},
                        {'term': {'feature_version': 'flow-window-v1' if category else 'v3'}},
                        *([{'term': {'event_type': category + '_alert'}}] if category else []),
                    ]}},
                    'sort': [{'timestamp': {'order': 'desc'}}, {'feature_doc_id': {'order': 'asc'}}],
                }
                if cursor is not None:
                    query['search_after'] = cursor
                response = self._request(f'/{PREDICTION_INDEX}/_search', body=query)
                hits = response.get('hits', {}).get('hits', [])
                for hit in hits:
                    record = hit.get('_source') or {}
                    key = record.get('wazuh_doc_id')
                    if (key in ids and key not in result
                            and record.get('model_version') == model_version
                            and isinstance(record.get('predicted_attack'), bool)
                            and (not category or (record.get('event_type') == category + '_alert' and record.get('feature_version') == 'flow-window-v1'))):
                        try:
                            score = float(record['attack_probability'])
                            threshold = float(record['threshold'])
                        except (TypeError, ValueError, KeyError):
                            continue
                        if 0 <= score <= 1 and 0 < threshold < 1:
                            result[key] = record
                processed += len(hits)
                if len(hits) < 500:
                    return result
                if processed >= 10000:
                    raise WazuhError('Слишком много записей прогнозирования')
                cursor = hits[-1].get('sort')
                if cursor is None:
                    raise WazuhError('Не получен курсор прогнозирования')
        except WazuhError as exc:
            # Независимая загрузка предупреждений
            logging.getLogger(__name__).warning('Не удалось получить прогнозы: %s', exc)
            return {}

    def alerts(self):
        body = {
            'size': self.limit,
            'track_total_hits': False,
            'query': {'bool': {'filter': self._filters() + [
                {'range': {'timestamp': {'gte': f'now-{self.days}d'}}},
            ]}},
            'sort': [{'timestamp': {'order': 'desc'}}],
        }
        hits = self._search(body)
        reviews = self._get_indexer_reviews(hit.get('_id') for hit in hits)
        labels = self._get_verified_labels([hit.get('_id') for hit in hits], reviews)
        return self._adapt_hits(hits, reviews, labels)

    def _adapt_hits(self, hits, reviews, labels):
        groups = {}
        for hit in hits:
            rule = str((hit.get('_source', {}).get('rule') or {}).get('id'))
            groups.setdefault(NETWORK_RULES.get(rule), []).append(hit)
        adapted = {}
        for category, rows in groups.items():
            state = self._runtime_state(category) if category else self._runtime_state()
            ids = [hit.get('_id') for hit in rows]
            predictions = (self._get_predictions(ids, state['model_version'], category) if category else self._get_predictions(ids, state['model_version'])) if state['mode'] == 'approved' else {}
            shadow = self._get_shadow_predictions(ids, state['model_version']) if state['mode'] == 'prototype' else {}
            for hit in rows:
                adapted[hit['_id']] = self._adapt(hit, reviews, predictions, shadow, state, labels)
        return [adapted[hit['_id']] for hit in hits]

    def get_alert(self, alert_id):
        if not _SAFE_ID.fullmatch(alert_id):
            return None
        body = {
            'size': 1,
            'query': {'bool': {'filter': self._filters() + [
                {'ids': {'values': [alert_id]}},
            ]}},
        }
        hits = self._search(body)
        if not hits:
            return None
        reviews = self._get_indexer_reviews([alert_id])
        labels = self._get_verified_labels([alert_id], reviews)
        return self._adapt_hits(hits, reviews, labels)[0]

    @staticmethod
    def _pretty_time(raw):
        if not raw:
            return '—'
        try:
            dt = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
            return dt.astimezone(timezone.utc).strftime('%d.%m.%Y %H:%M:%S UTC')
        except ValueError:
            return str(raw)

    def _adapt(self, hit, reviews, predictions, shadow_predictions, state, labels):
        src = hit.get('_source') or {}
        data = src.get('data') or {}
        rule = src.get('rule') or {}
        agent = src.get('agent') or {}
        _id = hit.get('_id', '')
        history = reviews.get(_id, [])
        frequency = rule.get('frequency')
        ip = data.get('srcip') or data.get('src_ip') or '—'
        user = data.get('srcuser') or data.get('dstuser') or '—'
        details = [
            {'label': 'Описание правила Wazuh', 'value': rule.get('description', '—')},
            {'label': 'ID события Wazuh', 'value': src.get('id', '—')},
            {'label': 'Индекс', 'value': hit.get('_index', '—')},
            {'label': 'Правило корреляции', 'value': str(rule.get('id', '—'))},
            {'label': 'Порог корреляции (событий)', 'value': str(frequency) if frequency is not None else '—'},
            {'label': 'Источник', 'value': ip},
            {'label': 'Тип журнала', 'value': src.get('location', '—')},
        ]
        category = NETWORK_RULES.get(str(rule.get('id')))
        network = data.get('socml') or {} if category else {}
        prediction = predictions.get(_id)
        if category:
            ip = network.get('src_ip') or '—'
            user = '—'
            details = [item for item in details if item['label'] not in ('Порог корреляции (событий)', 'Источник')]
            details += [{'label': 'Источник', 'value': ip}, {'label': 'Назначение', 'value': network.get('dst_ip','—')},
                        {'label': 'Происхождение', 'value': network.get('origin','—')},
                        {'label': 'Окно', 'value': network.get('window_id','—')}]
            details += [{'label': key, 'value': value} for key,value in (network.get('features') or {}).items()]
            if prediction and prediction.get('wazuh_index') != hit.get('_index'):
                prediction = None
        return {
            'category': category or 'ssh',
            'id': _id,
            'wazuh_id': str(src.get('id', '—')),
            'wazuh_index': str(hit.get('_index', '—')),
            'title': {
                '5712': 'Подозрение на перебор SSH: несуществующие пользователи',
                '5763': 'Подозрение на перебор SSH: ошибки пароля',
                '100510': 'Port Scan — подозрение на сканирование портов',
                '100511': 'DoS — подозрение на отказ в обслуживании',
            }.get(str(rule.get('id')), 'Предупреждение Wazuh'),
            'agent': agent.get('name', '—'),
            'source_ip': ip,
            'rule_id': str(rule.get('id', '—')),
            'failed_logins': frequency if frequency is not None else '—',
            'account': user,
            'timestamp': self._pretty_time(src.get('timestamp')),
            'timestamp_sort': src.get('timestamp') or '',
            'details': details,
            'raw_evidence': [src.get('full_log', ''), src.get('previous_output', '')],
            'review': history[-1] if history else None,
            'history': history,
            'prediction': prediction,
            'shadow_prediction': shadow_predictions.get(_id),
            'model_mode': state['mode'],
            'label_status': labels.get(_id),
        }

    def _append_review(self, record, event_id=None):
        doc_id = event_id or secrets.token_hex(16)
        record = {**record, 'review_event_id': doc_id}
        self._request(f'/{REVIEW_INDEX}/_create/{doc_id}?refresh=wait_for', body=record, method='PUT')
        return doc_id

    def record(self, alert_id, verdict, note):
        if verdict not in _ALLOWED:
            raise ValueError('Недопустимое решение аналитика')
        if len(note) > 500:
            raise ValueError('Комментарий не должен превышать 500 символов')
        # Защита от повторных решений
        with self._lock:
            alert = self.get_alert(alert_id)
            if alert is None:
                raise KeyError(alert_id)
            note = note.strip()
            history = alert['history']
            if history and history[-1]['verdict'] == verdict and history[-1]['note'] == note:
                return False
            now = datetime.now(timezone.utc)
            entry = {
                'wazuh_alert_id': alert['wazuh_id'],
                'wazuh_doc_id': alert_id,
                'wazuh_index': alert['wazuh_index'],
                'verdict': verdict,
                'note': note,
                'reviewer': 'Аналитик',
                'reviewed_at': now.strftime('%Y-%m-%d %H:%M:%S UTC'),
                'created_at': now.isoformat(timespec='microseconds'),
                'training_status': 'unverified',
                'origin': 'portal',
            }
            self._append_review(entry)
            return True
