#!/usr/bin/env python3
"""Инкрементальное обновление отдельной экспериментальной SGD-модели по одной проверенной метке."""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile

import joblib
import numpy as np
from opensearchpy import ConflictError

from ssh_prototype import (
    FEATURE_INDEX, LABEL_INDEX, FEATURES, MODEL_DIR, PROTOTYPE_INDEX,
    collect, connect, ensure_prediction_index, latest_labels, load_model,
    now_utc, scan_index,
)

UPDATED_ID = "prototype-v3-0002"
UPDATED_MODEL = "prototype-v3-0002.joblib"
UPDATED_MANIFEST = "prototype-v3-0002.json"


def selected_example(features, labels, alert_id, previous_feature_ids):
    """Находит один новый вектор с действующей проверенной меткой."""
    training, _ = collect(features, labels)
    candidates = [row for row in training if row[1] == alert_id]
    if len(candidates) != 1:
        raise ValueError("Не найдена ровно одна подтверждённая обучающая метка для Wazuh ID")
    row = candidates[0]
    if row[0] in previous_feature_ids:
        raise ValueError("Предупреждение уже включено в исходную модель; повторное обучение запрещено")
    chosen = latest_labels(labels)[alert_id]
    if chosen.get("source_type") != "controlled_attack" or chosen.get("verdict") != "tp":
        raise ValueError("Для этой проверки нужен подтверждённый TP controlled_attack")
    if chosen.get("training_status") != "verified":
        raise ValueError("Метка должна быть подтверждена")
    if chosen.get("training_eligible") is True or chosen.get("evaluation_eligible") is True:
        raise ValueError("Метка должна оставаться вне основной обучающей и контрольной выборок")
    return row, chosen


def score(payload, values):
    transformed = payload["scaler"].transform(values.reshape(1, -1))
    value = float(payload["model"].predict_proba(transformed)[0, 1])
    if not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError("Недопустимый результат классификатора")
    return value


def updated_candidate(previous_meta, previous_payload, row, label):
    """Не меняет исходную модель; оставляет скейлер неизменным."""
    feature_id, alert_id, y, values = row
    if tuple(previous_payload["feature_names"]) != FEATURES:
        raise ValueError("Несовместимые признаки модели")
    if previous_meta.get("model_id") != "prototype-v3-0001":
        raise ValueError("Неожиданная исходная модель")
    if previous_meta.get("approved") is not False:
        raise ValueError("Обновление допускается только для экспериментальной модели")
    before = score(previous_payload, values)
    candidate = copy.deepcopy(previous_payload)
    x_scaled = candidate["scaler"].transform(values.reshape(1, -1))
    candidate["model"].partial_fit(x_scaled, np.array([y], dtype=np.int64))
    after = score(candidate, values)
    meta = {
        "model_id": UPDATED_ID,
        "parent_model_id": previous_meta["model_id"],
        "feature_version": "v3",
        "prototype": True,
        "validation_status": "not_validated",
        "approved": False,
        "created_at": now_utc(),
        "counts": {
            "tp": int(previous_meta["counts"]["tp"]) + int(y == 1),
            "fp": int(previous_meta["counts"]["fp"]) + int(y == 0),
        },
        "training_feature_ids": list(previous_meta["training_feature_ids"]) + [feature_id],
        "incremental_feature_ids": [feature_id],
        "update_wazuh_doc_id": alert_id,
        "update_label_event_id": str(label.get("label_event_id") or ""),
        "update_method": "SGDClassifier.partial_fit; one sample, one update; fixed StandardScaler",
        "source_type": "controlled_only",
        "threshold": 0.5,
        "note": "Экспериментальная модель, не прошла независимую оценку. Обновлённый пример уже входит в обучение.",
    }
    return candidate, meta, before, after


def save_candidate(store, candidate, metadata):
    """Записывает только отдельную версию, без перезаписи исходных файлов."""
    if not store.is_dir():
        raise ValueError(f"Каталог модели не найден: {store}")
    model_path = store / UPDATED_MODEL
    manifest_path = store / UPDATED_MANIFEST
    if model_path.exists() or manifest_path.exists():
        raise FileExistsError("Версия 0002 уже существует; обновлять её повторно нельзя")
    model_tmp = None
    meta_tmp = None
    try:
        fd, model_tmp = tempfile.mkstemp(prefix=".incremental-", suffix=".joblib", dir=store)
        os.close(fd)
        joblib.dump(candidate, model_tmp)
        os.chmod(model_tmp, 0o600)
        fd, meta_tmp = tempfile.mkstemp(prefix=".incremental-", suffix=".json", dir=store)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(meta_tmp, 0o600)
        # Учитываем состояние запуска: повторный вызов не перезаписывает версию.
        if model_path.exists() or manifest_path.exists():
            raise FileExistsError("Версия создана параллельно; повторная запись запрещена")
        os.replace(model_tmp, model_path)
        model_tmp = None
        os.replace(meta_tmp, manifest_path)
        meta_tmp = None
    finally:
        for path in (model_tmp, meta_tmp):
            if path is not None and os.path.exists(path):
                os.unlink(path)
    return model_path, manifest_path


def load_candidate(store):
    with (store / UPDATED_MANIFEST).open(encoding="utf-8") as file:
        metadata = json.load(file)
    if (metadata.get("model_id") != UPDATED_ID or metadata.get("parent_model_id") != "prototype-v3-0001"
            or metadata.get("validation_status") != "not_validated" or metadata.get("approved") is not False):
        raise ValueError("Некорректная экспериментальная версия модели")
    payload = joblib.load(store / UPDATED_MODEL)  # Только локально созданный доверенный файл.
    if tuple(payload["feature_names"]) != FEATURES:
        raise ValueError("Несовместимый набор признаков модели")
    return metadata, payload


def predict_candidate(client, features, store, write):
    meta, payload = load_candidate(store)
    _, all_features = collect(features, [])
    training_ids = set(meta["training_feature_ids"])
    print(f"ПРОГНОЗЫ {meta['model_id']} (не оценка качества)")
    if write:
        ensure_prediction_index(client)
    created = existing = 0
    for hit, values in sorted(all_features, key=lambda item: item[0]["_id"]):
        src = hit["_source"]
        probability = score(payload, values)
        in_training = hit["_id"] in training_ids
        print(f"  {src['wazuh_doc_id']}: score={probability:.4f} "
              f"(обучающий пример: {'да' if in_training else 'нет'})")
        if not write:
            continue
        record = {
            "timestamp": now_utc(),
            "feature_doc_id": hit["_id"],
            "wazuh_doc_id": src["wazuh_doc_id"],
            "wazuh_index": src["wazuh_index"],
            "rule_id": str(src["rule_id"]),
            "model_id": meta["model_id"],
            "feature_version": "v3",
            "prototype": True,
            "validation_status": "not_validated",
            "attack_score": round(probability, 6),
            "predicted_attack": bool(probability >= 0.5),
            "threshold": 0.5,
            "in_training_set": in_training,
        }
        document_id = hashlib.sha256((meta["model_id"] + "|" + hit["_index"] + "|" + hit["_id"]).encode()).hexdigest()
        try:
            client.index(index=PROTOTYPE_INDEX, id=document_id, body=record,
                         op_type="create", refresh="wait_for")
            created += 1
        except ConflictError:
            existing += 1
    if write:
        print(f"Прогнозы новой версии: создано={created}; уже существовало={existing}")
    else:
        print("Режим просмотра: документы не записаны")


def run(args):
    client = connect(args)
    try:
        features = scan_index(client, FEATURE_INDEX, args.max_records)
        if args.command == "update":
            labels = scan_index(client, LABEL_INDEX, args.max_records)
            previous_meta, previous_payload = load_model(Path(args.store))
            row, verified_label = selected_example(
                features, labels, args.alert_id, set(previous_meta["training_feature_ids"])
            )
            candidate, new_meta, before, after = updated_candidate(
                previous_meta, previous_payload, row, verified_label
            )
            print(f"Исходная модель: {previous_meta['model_id']}")
            print(f"Вектор: {row[0]} | Wazuh ID: {row[1]}")
            print(f"До обновления: score={before:.4f}")
            print(f"После одного partial_fit: score={after:.4f}")
            print(f"TP={new_meta['counts']['tp']}; FP={new_meta['counts']['fp']}")
            print("Статус: not_validated; основная модель не активирована")
            if not args.write:
                print("Предпросмотр: версия не записана, добавьте --write")
                return
            model_file, manifest_file = save_candidate(Path(args.store), candidate, new_meta)
            print(f"Создана новая версия: {model_file}")
            print(f"Манифест: {manifest_file}")
        elif args.command == "predict":
            predict_candidate(client, features, Path(args.store), args.write)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9200)
    parser.add_argument("--user", default="admin")
    parser.add_argument("--ca", default="/etc/soc-ml/root-ca.pem")
    parser.add_argument("--store", default=str(MODEL_DIR))
    parser.add_argument("--max-records", type=int, default=5000)
    commands = parser.add_subparsers(dest="command", required=True)
    command_update = commands.add_parser("update", help="Получить новую экспериментальную версию через partial_fit")
    command_update.add_argument("--alert-id", required=True)
    command_update.add_argument("--write", action="store_true")
    command_predict = commands.add_parser("predict", help="Рассчитать оценки новой версии")
    command_predict.add_argument("--write", action="store_true")
    args = parser.parse_args()
    try:
        run(args)
    except Exception as exc:
        parser.exit(2, f"Ошибка: {exc}\n")


if __name__ == "__main__":
    main()
