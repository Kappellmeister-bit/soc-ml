#!/usr/bin/env python3
"""Создание индекса прогнозов и настройка ограниченных прав доступа."""
import os
from getpass import getpass

from opensearchpy import OpenSearch

INDEX = 'soc-ml-predictions-v1'
ROLE_WRITER = 'socml-ssh-predictions-writer'
ROLE_READER = 'socml-ssh-predictions-reader'
MAPPING = {
    'settings': {'number_of_shards': 1, 'number_of_replicas': 0},
    'mappings': {
        'dynamic': 'strict',
        'properties': {
            'timestamp': {'type': 'date'},
            'feature_doc_id': {'type': 'keyword'},
            'feature_index': {'type': 'keyword'},
            'wazuh_doc_id': {'type': 'keyword'},
            'wazuh_index': {'type': 'keyword'},
            'wazuh_alert_id': {'type': 'keyword'},
            'agent_name': {'type': 'keyword'},
            'source_ip': {'type': 'ip', 'ignore_malformed': True},
            'feature_version': {'type': 'keyword'},
            'model_version': {'type': 'keyword'},
            'attack_probability': {'type': 'float'},
            'predicted_attack': {'type': 'boolean'},
            'threshold': {'type': 'float'},
        },
    },
}


def install(client):
    if not client.indices.exists(INDEX):
        client.indices.create(INDEX, body=MAPPING)
        print(f'Создан индекс {INDEX}')
    else:
        current = client.indices.get_mapping(INDEX)[INDEX]['mappings']
        if current.get('dynamic') != 'strict' or not set(MAPPING['mappings']['properties']).issubset(current.get('properties', {})):
            raise RuntimeError('Несовместимая схема существующего индекса')
        print(f'Индекс {INDEX} существует')
    roles = [
        (ROLE_WRITER, 'socml-worker', [
            {'index_patterns': ['soc-ml-features-v2'], 'allowed_actions': ['read', 'indices:data/read/scroll', 'indices:data/read/scroll/clear']},
            {'index_patterns': [INDEX], 'allowed_actions': ['read', 'index']},
        ], ['indices:data/read/scroll', 'indices:data/read/scroll/clear']),
        (ROLE_READER, 'socml-portal-reader', [
            {'index_patterns': [INDEX], 'allowed_actions': ['read']},
        ], []),
    ]
    for role, user, permissions, cluster_permissions in roles:
        client.transport.perform_request('PUT', f'/_plugins/_security/api/roles/{role}', body={
            'description': 'SOC-ML: прогнозы SSH', 'cluster_permissions': cluster_permissions,
            'index_permissions': permissions, 'tenant_permissions': [],
        })
        client.transport.perform_request('PUT', f'/_plugins/_security/api/rolesmapping/{role}', body={
            'users': [user], 'backend_roles': [], 'hosts': [],
        })
        print(f'{role} → {user}')


def main():
    if os.geteuid() != 0:
        raise SystemExit('Запускайте от root на soc-ml-01')
    username = input('Администратор Indexer [admin]: ').strip() or 'admin'
    password = getpass('Пароль: ')
    client = OpenSearch(
        hosts=[{'host': '127.0.0.1', 'port': 9200}],
        http_auth=(username, password), use_ssl=True, verify_certs=True,
        ca_certs='/etc/soc-ml/root-ca.pem', ssl_assert_hostname=False,
        timeout=30,
    )
    install(client)


if __name__ == '__main__':
    main()
