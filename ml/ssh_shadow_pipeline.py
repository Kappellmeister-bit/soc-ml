#!/usr/bin/env python3
"""Автоматическое извлечение SSH-признаков и теневые прогнозы экспериментальной модели."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from pathlib import Path
from types import SimpleNamespace

import joblib
from opensearchpy import ConflictError

import ssh_features
import ssh_prototype

MODEL_DIR = Path('/var/lib/soc-ml/ssh-prototype-v3')
PROTOTYPE_INDEX = 'soc-ml-prototype-predictions-v1'
DEFAULT_MODEL = 'prototype-v3-0002'


def load_prototype(version: str, store: Path = MODEL_DIR):
    """Читает неизменяемую локальную версию; не активирует основную модель."""
    if not re.fullmatch(r'prototype-v3-[0-9]{4}', version):
        raise ValueError('Недопустимый идентификатор экспериментальной модели')
    manifest_path = store / f'{version}.json'
    model_path = store / f'{version}.joblib'
    if not manifest_path.is_file() or not model_path.is_file():
        raise FileNotFoundError(f'Модель {version} отсутствует в {store}')
    if manifest_path.is_symlink() or model_path.is_symlink():
        raise ValueError('Символьные ссылки на файлы модели не допускаются')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if (manifest.get('model_id') != version or manifest.get('feature_version') != 'v3'
            or manifest.get('prototype') is not True
            or manifest.get('validation_status') != 'not_validated'
            or manifest.get('approved') is not False
            or not isinstance(manifest.get('training_feature_ids'), list)):
        raise ValueError('Несовместимый или неэкспериментальный манифест модели')
    # joblib загружается только из каталога локально созданных доверенных моделей.
    payload = joblib.load(model_path)
    if tuple(payload.get('feature_names') or ()) != ssh_prototype.FEATURES:
        raise ValueError('Набор признаков модели не соответствует SSH v3')
    if (not hasattr(payload.get('model'), 'predict_proba')
            or not hasattr(payload.get('scaler'), 'transform')):
        raise ValueError('В файле модели отсутствует классификатор или нормализатор')
    threshold = float(manifest.get('threshold', 0.5))
    if not math.isfinite(threshold) or not 0 < threshold < 1:
        raise ValueError('Недопустимый порог классификации')
    return manifest, payload, threshold


def prediction_id(model_id: str, hit: dict) -> str:
    """Сохраняет формат идентификаторов предыдущих экспериментальных прогнозов."""
    return hashlib.sha256(
        f"{model_id}|{hit['_index']}|{hit['_id']}".encode('utf-8')
    ).hexdigest()


def predict(client, version: str, *, write: bool, limit: int, store: Path = MODEL_DIR):
    manifest, payload, threshold = load_prototype(version, store)
    training = set(manifest['training_feature_ids'])
    hits = ssh_prototype.scan_index(client, ssh_prototype.FEATURE_INDEX, limit)
    created = existing = 0
    for hit in sorted(hits, key=lambda item: (item['_index'], item['_id'])):
        src = hit['_source']
        vector = ssh_prototype.feature_vector(hit)
        alert_id = src['wazuh_doc_id']
        doc_id = prediction_id(version, hit)
        if write and client.exists(index=PROTOTYPE_INDEX, id=doc_id):
            existing += 1
            continue
        transformed = payload['scaler'].transform(vector.reshape(1, -1))
        score = float(payload['model'].predict_proba(transformed)[0, 1])
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError(f'Недопустимый прогноз: {alert_id}')
        record = {
            'timestamp': ssh_prototype.now_utc(),
            'feature_doc_id': hit['_id'],
            'wazuh_doc_id': alert_id,
            'wazuh_index': src['wazuh_index'],
            'rule_id': str(src['rule_id']),
            'model_id': version,
            'feature_version': 'v3',
            'prototype': True,
            'validation_status': 'not_validated',
            'attack_score': round(score, 6),
            'predicted_attack': bool(score >= threshold),
            'threshold': threshold,
            'in_training_set': hit['_id'] in training,
        }
        print(f"  {alert_id}: score={score:.4f}; версия={version}; обучающий={record['in_training_set']}")
        if write:
            try:
                client.index(index=PROTOTYPE_INDEX, id=doc_id, body=record,
                             op_type='create', refresh='wait_for')
                created += 1
            except ConflictError:
                existing += 1
    print(f'Теневые прогнозы: новых={created}, существующих={existing}; модель={version}')
    return {'created': created, 'existing': existing, 'model_id': version}


def run(client, args):
    # Один цикл обрабатывает оба этапа; отказ экстрактора не скрывается.
    if not args.skip_features:
        options = SimpleNamespace(
            days=args.days,
            settle_seconds=args.settle_seconds,
            alert_limit=args.alert_limit,
            event_limit=args.event_limit,
            history_limit=args.history_limit,
            source_registry=args.source_registry,
            write=args.write,
        )
        ssh_features.execute(client, options)
    return predict(client, args.model, write=args.write, limit=args.max_features,
                   store=Path(args.store))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='Записывать признаки и теневые прогнозы')
    parser.add_argument('--skip-features', action='store_true', help='Не запускать извлечение признаков')
    parser.add_argument('--model', default=DEFAULT_MODEL, help='Фиксированная версия экспериментальной модели')
    parser.add_argument('--store', default=str(MODEL_DIR))
    parser.add_argument('--days', type=int, default=2, help='Глубина поиска новых предупреждений')
    parser.add_argument('--settle-seconds', type=int, default=180)
    parser.add_argument('--alert-limit', type=int, default=1000)
    parser.add_argument('--event-limit', type=int, default=2000)
    parser.add_argument('--history-limit', type=int, default=30000)
    parser.add_argument('--max-features', type=int, default=5000)
    parser.add_argument('--source-registry', default='/etc/soc-ml/ssh-source-registry.json')
    args = parser.parse_args()
    if (min(args.days, args.alert_limit, args.event_limit, args.history_limit, args.max_features) < 1
            or args.settle_seconds < 0):
        parser.error('Недопустимые числовые параметры')
    # Проверка модели проводится до запросов и записи признаков.
    load_prototype(args.model, Path(args.store))
    client = ssh_features.get_client()  # существующий socml-worker и файл пароля
    try:
        run(client, args)
        if not args.write:
            print('Предпросмотр: изменения в Indexer не вносились')
    finally:
        client.close()


if __name__ == '__main__':
    main()
