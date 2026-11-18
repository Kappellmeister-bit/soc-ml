"""Чтение предупреждений и хранение решений аналитиков в Wazuh Indexer."""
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
        # У сертификата Wazuh может отсутствовать IP-адрес в SAN.
        context.check_hostname = False
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        rules = os.environ.get('SOCML_WAZUH_RULES', '5712,5763').split(',')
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
            # Не подменяем отказ Indexer записью в локальный файл.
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

    def _get_indexer_reviews(self, alert_ids):
        """Возвращает историю решений по идентификатору документа Wazuh.

        Постраничная загрузка не позволяет незаметно обрезать историю.
        """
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

    def _get_predictions(self, alert_ids):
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
                                'predicted_attack', 'threshold', 'timestamp'],
                    'query': {'terms': {'wazuh_doc_id': ids}},
                    'sort': [{'timestamp': {'order': 'desc'}}, {'feature_doc_id': {'order': 'asc'}}],
                }
                if cursor is not None:
                    query['search_after'] = cursor
                response = self._request(f'/{PREDICTION_INDEX}/_search', body=query)
                hits = response.get('hits', {}).get('hits', [])
                for hit in hits:
                    record = hit.get('_source') or {}
                    key = record.get('wazuh_doc_id')
                    if key in ids and key not in result:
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
            # Ошибка подсистемы прогнозирования не блокирует просмотр предупреждений.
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
        predictions = self._get_predictions(hit.get('_id') for hit in hits)
        return [self._adapt(hit, reviews, predictions) for hit in hits]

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
        return self._adapt(hits[0], self._get_indexer_reviews([alert_id]),
                           self._get_predictions([alert_id]))

    @staticmethod
    def _pretty_time(raw):
        if not raw:
            return '—'
        try:
            dt = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
            return dt.astimezone(timezone.utc).strftime('%d.%m.%Y %H:%M:%S UTC')
        except ValueError:
            return str(raw)

    def _adapt(self, hit, reviews, predictions):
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
        return {
            'id': _id,
            'wazuh_id': str(src.get('id', '—')),
            'wazuh_index': str(hit.get('_index', '—')),
            'title': {
                '5712': 'Подозрение на перебор SSH: несуществующие пользователи',
                '5763': 'Подозрение на перебор SSH: ошибки пароля',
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
            'prediction': predictions.get(_id),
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
        # Блокировка предотвращает одновременную запись одинаковых решений
        # в одном процессе. Повторные запросы дополнительно проверяются по Indexer.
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
