#!/usr/bin/env python3
"""Additive mapping update for metadata of automatically generated FP reviews.

Run on soc-ml-01 as root with admin credentials. No document is deleted.
"""
import argparse
from getpass import getpass
from pathlib import Path

INDEX = 'soc-ml-reviews-v1'
FIELDS = {
    'model_version': 'keyword',
    'model_score': 'float',
    'auto_threshold': 'float',
    'event_type': 'keyword',
    'policy_revision': 'keyword',
    'prediction_timestamp': 'date',
}


def prepare(client, write=False):
    if not client.indices.exists(index=INDEX):
        raise RuntimeError('Индекс отзывов отсутствует')
    mapping = client.indices.get_mapping(index=INDEX)[INDEX]['mappings']
    if mapping.get('dynamic') != 'strict':
        raise RuntimeError('Для безопасности требуется dynamic=strict')
    properties = mapping.get('properties') or {}
    for key, typ in FIELDS.items():
        if key in properties and properties[key].get('type') != typ:
            raise RuntimeError(f'Несовместимый тип {key}; изменений нет')
    missing = {name: {'type': typ} for name, typ in FIELDS.items() if name not in properties}
    if not missing:
        print('Все поля уже существуют, ничего менять не нужно')
        return 0
    if not write:
        print('Предпросмотр: добавить поля:', ', '.join(missing), '; изменений нет')
        return len(missing)
    client.indices.put_mapping(index=INDEX, body={'properties': missing})
    updated = client.indices.get_mapping(index=INDEX)[INDEX]['mappings'].get('properties') or {}
    if any(updated.get(k, {}).get('type') != v for k, v in FIELDS.items()):
        raise RuntimeError('Проверка mapping после записи не прошла')
    print(f'Добавлено {len(missing)} полей, исходные документы не изменялись')
    return len(missing)


def main():
    from opensearchpy import OpenSearch
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    ca = next((p for p in (Path('/etc/soc-ml/root-ca.pem'),
                          Path('/etc/wazuh-indexer/certs/root-ca.pem')) if p.is_file()), None)
    if ca is None:
        raise SystemExit('CA Indexer не найден')
    user = input('Администратор Indexer [admin]: ').strip() or 'admin'
    password = getpass('Пароль администратора Indexer: ')
    if not password:
        raise SystemExit('Пароль не задан')
    client = OpenSearch(hosts=[{'host': '127.0.0.1', 'port': 9200}],
                        http_auth=(user, password), use_ssl=True, verify_certs=True,
                        ca_certs=str(ca), ssl_assert_hostname=False, timeout=30)
    try:
        prepare(client, args.write)
    finally:
        client.close()


if __name__ == '__main__':
    main()
