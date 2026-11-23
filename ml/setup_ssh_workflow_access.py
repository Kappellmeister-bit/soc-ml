#!/usr/bin/env python3
"""One-time admin preparation for the runtime index and narrow additional roles.

This does not modify existing SOC-ML role mappings or Wazuh indices.
"""
from getpass import getpass
from pathlib import Path
from opensearchpy import OpenSearch

RUNTIME = 'soc-ml-runtime-v1'
MAPPING = {
    'settings': {'number_of_shards': 1, 'number_of_replicas': 0},
    'mappings': {'dynamic': 'strict', 'properties': {
        'timestamp': {'type': 'date'}, 'mode': {'type': 'keyword'},
        'model_version': {'type': 'keyword'}, 'feature_version': {'type': 'keyword'},
    }},
}


def setup(client):
    # Readiness checks before writing any role to avoid a partially configured install.
    for index in ('soc-ml-features-v3', 'soc-ml-labels-v1', 'soc-ml-reviews-v1',
                  'soc-ml-predictions-v1', 'soc-ml-prototype-predictions-v1'):
        if not client.indices.exists(index=index):
            raise RuntimeError(f'Индекс {index} отсутствует; настройка не выполнялась')
    if not client.indices.exists(index=RUNTIME):
        client.indices.create(index=RUNTIME, body=MAPPING)
        print('Создан', RUNTIME)
    else:
        actual = client.indices.get_mapping(index=RUNTIME)[RUNTIME]['mappings']
        expected = MAPPING['mappings']['properties']
        if actual.get('dynamic') != 'strict' or any(
            (actual.get('properties') or {}).get(k, {}).get('type') != value['type']
            for k, value in expected.items()
        ):
            raise RuntimeError(f'Индекс {RUNTIME} имеет несовместимый mapping')
    role_specs = (
        ('socml-ssh-workflow-v1-worker', 'socml-worker', [
            {'index_patterns': [RUNTIME, 'soc-ml-predictions-v1'],
             'allowed_actions': ['read', 'index']},
            {'index_patterns': ['soc-ml-features-v3', 'soc-ml-labels-v1', 'soc-ml-reviews-v1'],
             'allowed_actions': ['read', 'indices:data/read/scroll', 'indices:data/read/scroll/clear']},
        ], ['indices:data/read/scroll', 'indices:data/read/scroll/clear']),
        ('socml-ssh-workflow-v1-portal', 'socml-portal-reader', [
            {'index_patterns': [RUNTIME, 'soc-ml-labels-v1'], 'allowed_actions': ['read']},
        ], []),
    )
    for role, user, perms, clusters in role_specs:
        client.transport.perform_request('PUT', f'/_plugins/_security/api/roles/{role}', body={
            'description': 'SOC-ML SSH v3 workflow, separate least-privilege role',
            'cluster_permissions': clusters,
            'index_permissions': perms,
            'tenant_permissions': [],
        })
        client.transport.perform_request('PUT', f'/_plugins/_security/api/rolesmapping/{role}', body={
            'users': [user], 'backend_roles': [], 'hosts': [],
        })
        print(f'Настроена роль: {role} → {user}')


def main():
    ca = Path('/etc/soc-ml/root-ca.pem')
    if not ca.is_file():
        raise SystemExit('Не найден CA сертификат Indexer')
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
