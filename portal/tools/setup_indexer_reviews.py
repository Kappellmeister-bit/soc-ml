#!/usr/bin/env python3
"""Создание индекса решений аналитиков и отдельной роли Indexer."""
import base64
import getpass
import json
import os
import ssl
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler

CA = '/etc/wazuh-indexer/certs/root-ca.pem'
URL = 'https://127.0.0.1:9200'
INDEX = 'soc-ml-reviews-v1'
ROLE = 'socml-portal-reviews-role'
USER = 'socml-portal-reader'

MAPPING = {
    'settings': {'number_of_shards': 1, 'number_of_replicas': 0},
    'mappings': {
        'dynamic': 'strict',
        'properties': {
            'review_event_id': {'type': 'keyword'},
            'wazuh_doc_id': {'type': 'keyword'},
            'wazuh_alert_id': {'type': 'keyword'},
            'wazuh_index': {'type': 'keyword'},
            'verdict': {'type': 'keyword'},
            'note': {'type': 'text', 'index': False},
            'reviewer': {'type': 'keyword'},
            'reviewed_at': {'type': 'keyword'},
            'created_at': {'type': 'date'},
            'training_status': {'type': 'keyword'},
            'origin': {'type': 'keyword'},
        },
    },
}

def main():
    if os.geteuid() != 0:
        raise SystemExit('Требуются права root на сервере Wazuh')
    if not os.path.exists(CA):
        raise SystemExit(f'Не найден сертификат CA: {CA}')
    admin = input('Имя администратора Indexer [admin]: ').strip() or 'admin'
    pwd = getpass.getpass('Пароль администратора Indexer: ')
    context = ssl.create_default_context(cafile=CA)
    context.check_hostname = False  # Адрес подключения может отсутствовать в SAN сертификата.
    opener = build_opener(HTTPSHandler(context=context), ProxyHandler({}))
    auth = 'Basic ' + base64.b64encode(f'{admin}:{pwd}'.encode()).decode()
    del pwd

    def call(method, endpoint, body=None, allow_404=False):
        payload = None if body is None else json.dumps(body).encode('utf-8')
        req = Request(URL + endpoint, data=payload,
                      headers={'Authorization': auth, 'Content-Type': 'application/json'}, method=method)
        try:
            with opener.open(req, timeout=20) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            if exc.code == 404 and allow_404:
                return 404, {}
            raise RuntimeError(f'{method} {endpoint}: HTTP {exc.code}') from exc
        except (URLError, OSError) as exc:
            raise RuntimeError(f'{method} {endpoint}: Ошибка соединения с Indexer') from exc

    status, _ = call('GET', f'/_plugins/_security/api/internalusers/{USER}', allow_404=True)
    if status == 404:
        raise SystemExit(f'Пользователь {USER} не найден; сначала создайте служебного пользователя')

    status, existing = call('GET', f'/{INDEX}', allow_404=True)
    if status == 404:
        call('PUT', f'/{INDEX}', MAPPING)
        print(f'Создан индекс {INDEX} (1 сегмент, 0 реплик)')
    else:
        props = existing.get(INDEX, {}).get('mappings', {}).get('properties', {})
        if any(field not in props or props[field].get('type') != definition['type']
               for field, definition in MAPPING['mappings']['properties'].items()):
            raise SystemExit(f'{INDEX} имеет несовместимую схему; изменений не внесено')
        print(f'{INDEX} уже существует; схема проверена')

    # Существующая роль чтения предупреждений остаётся без изменений.
    role = {
        'description': 'Решения аналитиков; исходные предупреждения доступны только для чтения',
        'cluster_permissions': [],
        'index_permissions': [{
            'index_patterns': [INDEX],
            'allowed_actions': ['read', 'index'],
        }],
        'tenant_permissions': [],
    }
    call('PUT', f'/_plugins/_security/api/roles/{ROLE}', role)
    call('PUT', f'/_plugins/_security/api/rolesmapping/{ROLE}', {
        'users': [USER], 'backend_roles': [], 'hosts': [],
    })
    print(f'Назначена роль {ROLE} пользователю {USER}')
    print(f'У пользователя нет прав записи в wazuh-alerts-*; запись разрешена в {INDEX}')
    print('Пароли не сохранялись и не выводились.')

if __name__ == '__main__':
    main()
