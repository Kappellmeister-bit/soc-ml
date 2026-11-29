#!/usr/bin/env python3
"""Подготовка индексов SSH на существующем Wazuh Indexer.

Используются только предоставленные учётные данные и права. Пользователи и роли
не создаются, старые документы и индексы не удаляются.
"""
from __future__ import annotations

import os
import sys
from copy import deepcopy
from pathlib import Path

# Модули в ml/ содержат те же схемы, которые использует программа.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'ml'))
import setup_ssh_features
import setup_ssh_predictions
import setup_ssh_workflow_access
import ssh_labels
import ssh_prototype

REVIEW_INDEX = 'soc-ml-reviews-v1'
REVIEW_FIELDS = {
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
    'model_version': {'type': 'keyword'},
    'model_score': {'type': 'float'},
    'auto_threshold': {'type': 'float'},
    'event_type': {'type': 'keyword'},
    'policy_revision': {'type': 'keyword'},
    'prediction_timestamp': {'type': 'date'},
}


def definitions():
    """Порядок учитывает зависимости. Дополнение схем не затрагивает документы."""
    labels = deepcopy(ssh_labels.MAPPING)
    labels['mappings']['properties']['review_event_id'] = {'type': 'keyword'}
    return {
        setup_ssh_features.INDEX: setup_ssh_features.MAPPING,
        ssh_labels.LABEL_INDEX: labels,
        REVIEW_INDEX: {'settings': {'number_of_shards': 1, 'number_of_replicas': 0},
                       'mappings': {'dynamic': 'strict', 'properties': REVIEW_FIELDS}},
        setup_ssh_predictions.INDEX: setup_ssh_predictions.MAPPING,
        ssh_prototype.PROTOTYPE_INDEX: ssh_prototype.MAPPING,
        setup_ssh_workflow_access.RUNTIME: setup_ssh_workflow_access.MAPPING,
    }


def ensure_index(client, name, mapping):
    if not client.indices.exists(index=name):
        client.indices.create(index=name, body=mapping)
        print(f'Создан индекс {name}')
        return 'created'
    actual = client.indices.get_mapping(index=name)[name]['mappings']
    if actual.get('dynamic') != 'strict':
        raise RuntimeError(f'{name}: необходим dynamic=strict')
    exists = actual.get('properties') or {}
    required = mapping['mappings']['properties']
    for key, definition in required.items():
        if key in exists and exists[key].get('type') != definition.get('type'):
            raise RuntimeError(f'{name}: несовместимый тип поля {key}')
    missing = {key: value for key, value in required.items() if key not in exists}
    if missing:
        client.indices.put_mapping(index=name, body={'properties': missing})
        print(f'{name}: добавлено {len(missing)} полей')
    else:
        print(f'{name}: схема уже подготовлена')
    return 'updated' if missing else 'existing'


def main():
    from opensearchpy import OpenSearch
    host = os.environ['SOCML_INDEXER_HOST']
    user = os.environ['SOCML_INDEXER_USER']
    password = Path(os.environ['SOCML_INDEXER_PASSWORD_FILE']).read_text(encoding='utf-8').strip()
    ca = os.environ['SOCML_INDEXER_CA']
    if not password:
        raise RuntimeError('Пароль Indexer пуст')
    client = OpenSearch(hosts=[{'host': host, 'port': 9200}],
                        http_auth=(user, password), use_ssl=True,
                        verify_certs=True, ca_certs=ca,
                        ssl_assert_hostname=False, timeout=30)
    try:
        if not client.ping():
            raise RuntimeError('Нет соединения с Indexer: проверьте адрес, CA и учётные данные')
        # Сначала проверяем имеющиеся схемы, чтобы минимизировать частичные изменения.
        for name, mapping in definitions().items():
            if client.indices.exists(index=name):
                actual = client.indices.get_mapping(index=name)[name]['mappings']
                if actual.get('dynamic') != 'strict':
                    raise RuntimeError(f'{name}: несовместимая схема')
                for field, info in mapping['mappings']['properties'].items():
                    if field in actual.get('properties', {}) and actual['properties'][field].get('type') != info['type']:
                        raise RuntimeError(f'{name}: несовместимое поле {field}')
        for name, mapping in definitions().items():
            ensure_index(client, name, mapping)
    finally:
        client.close()


if __name__ == '__main__':
    main()
