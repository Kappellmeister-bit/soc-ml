#!/usr/bin/env python3
"""Ограниченное право записи теневых прогнозов для существующего socml-worker."""

from getpass import getpass
from pathlib import Path

from opensearchpy import OpenSearch

INDEX = 'soc-ml-prototype-predictions-v1'
ROLE = 'socml-shadow-predictions-writer'
WORKER = 'socml-worker'
REQUIRED_FIELDS = {
    'timestamp': 'date',
    'feature_doc_id': 'keyword',
    'wazuh_doc_id': 'keyword',
    'wazuh_index': 'keyword',
    'rule_id': 'keyword',
    'model_id': 'keyword',
    'feature_version': 'keyword',
    'prototype': 'boolean',
    'validation_status': 'keyword',
    'attack_score': 'float',
    'predicted_attack': 'boolean',
    'threshold': 'float',
    'in_training_set': 'boolean',
}


def setup(client):
    if not client.indices.exists(index='soc-ml-features-v3'):
        raise RuntimeError('Не найден индекс soc-ml-features-v3')
    if not client.indices.exists(index=INDEX):
        raise RuntimeError(f'Не найден {INDEX}: сначала выполните ручной prototype predict')
    current = client.indices.get_mapping(index=INDEX)[INDEX]['mappings']
    fields = current.get('properties', {})
    if current.get('dynamic') != 'strict' or any(
        fields.get(name, {}).get('type') != typ for name, typ in REQUIRED_FIELDS.items()
    ):
        raise RuntimeError(f'Несовместимая схема {INDEX}; права не изменены')
    client.transport.perform_request('PUT', f'/_plugins/_security/api/roles/{ROLE}', body={
        'description': 'Запись теневых прогнозов SSH v3 без доступа к меткам и пользователям',
        'cluster_permissions': [],
        'index_permissions': [{
            'index_patterns': [INDEX],
            'allowed_actions': ['read', 'index'],
        }],
        'tenant_permissions': [],
    })
    client.transport.perform_request('PUT', f'/_plugins/_security/api/rolesmapping/{ROLE}', body={
        'users': [WORKER], 'backend_roles': [], 'hosts': [],
    })
    print(f'Роль {ROLE} назначена {WORKER}; другие индексы не менялись')


def main():
    ca = Path('/etc/soc-ml/root-ca.pem')
    if not ca.is_file():
        raise SystemExit('Не найден сертификат Indexer')
    user = input('Администратор Indexer [admin]: ').strip() or 'admin'
    password = getpass('Пароль администратора Indexer: ')
    if not password:
        raise SystemExit('Пароль не задан')
    client = OpenSearch(
        hosts=[{'host': '127.0.0.1', 'port': 9200}],
        http_auth=(user, password), use_ssl=True, verify_certs=True,
        ca_certs=str(ca), ssl_assert_hostname=False, timeout=30,
    )
    try:
        setup(client)
    finally:
        client.close()


if __name__ == '__main__':
    main()
