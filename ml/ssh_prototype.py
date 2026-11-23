#!/usr/bin/env python3
"""Первое экспериментальное обучение SGD и прогнозы по подтверждённым SSH-сценариям."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

import joblib
import numpy as np
from opensearchpy import ConflictError, OpenSearch, helpers
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import StandardScaler

FEATURE_INDEX = "soc-ml-features-v3"
LABEL_INDEX = "soc-ml-labels-v1"
PROTOTYPE_INDEX = "soc-ml-prototype-predictions-v1"
MODEL_DIR = Path("/var/lib/soc-ml/ssh-prototype-v3")
FEATURES = (
    "failure_events", "unique_accounts", "distinct_source_ports",
    "events_per_minute", "max_events_10s", "event_span_seconds",
    "missing_port_events", "prior_failures_24h", "prior_successes_24h",
    "prior_distinct_accounts_24h", "prior_bruteforce_alerts_7d",
    "source_context_known", "known_automation_source", "is_password_failure_alert",
)
ORIGINS = {"controlled_attack": "tp", "controlled_benign": "fp"}
MAPPING = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {"dynamic": "strict", "properties": {
        "timestamp": {"type": "date"},
        "feature_doc_id": {"type": "keyword"},
        "wazuh_doc_id": {"type": "keyword"},
        "wazuh_index": {"type": "keyword"},
        "rule_id": {"type": "keyword"},
        "model_id": {"type": "keyword"},
        "feature_version": {"type": "keyword"},
        "prototype": {"type": "boolean"},
        "validation_status": {"type": "keyword"},
        "attack_score": {"type": "float"},
        "predicted_attack": {"type": "boolean"},
        "threshold": {"type": "float"},
        "in_training_set": {"type": "boolean"},
    }},
}


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def connect(args):
    ca = Path(args.ca)
    if not ca.is_file():
        raise ValueError(f"Не найден сертификат: {ca}")
    password = getpass(f"Пароль Indexer ({args.user}): ")
    if not password:
        raise ValueError("Пароль пуст")
    return OpenSearch(
        hosts=[{"host": args.host, "port": args.port}],
        http_auth=(args.user, password), use_ssl=True, verify_certs=True,
        ca_certs=str(ca), ssl_assert_hostname=False,
        timeout=30, max_retries=1, retry_on_timeout=True,
    )


def scan_index(client, index, limit):
    hits = []
    for item in helpers.scan(
        client, index=index, query={"query": {"match_all": {}}},
        size=200, scroll="2m", clear_scroll=True, request_timeout=60,
    ):
        hits.append(item)
        if len(hits) > limit:
            raise ValueError(f"Слишком много записей в {index}, максимум {limit}")
    return hits


def latest_labels(hits):
    latest = {}
    for hit in hits:
        value = hit.get("_source") or {}
        alert_id = str(value.get("wazuh_doc_id") or "")
        if not alert_id:
            continue
        order = (str(value.get("created_at") or ""),
                 str(value.get("label_event_id") or hit.get("_id") or ""))
        if alert_id not in latest or order > latest[alert_id][0]:
            latest[alert_id] = (order, value)
    return {key: value[1] for key, value in latest.items()}


def feature_vector(hit):
    src = hit.get("_source") or {}
    if src.get("feature_version") != "v3" or src.get("event_type") != "ssh_bruteforce_alert":
        raise ValueError("Требуется схема SSH v3")
    rule = str(src.get("rule_id") or "")
    if rule not in {"5712", "5763"}:
        raise ValueError("Неподдерживаемое правило SSH")
    values = np.asarray([float((src.get("features") or {})[name]) for name in FEATURES], dtype=float)
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError("Некорректные значения признаков")
    n, users, ports, rate, burst, span, missing = values[:7]
    if (n < 1 or users > n or ports > n or burst > n or missing > n
            or span > 120.001 or abs(rate - n / 2) > 0.011):
        raise ValueError("Несогласованные временные признаки")
    if values[9] > values[7]:
        raise ValueError("Несогласованная история аккаунтов")
    if any(value not in (0, 1) for value in values[11:]):
        raise ValueError("Контекст источника и тип правила должны быть двоичными")
    if values[12] > values[11] or values[13] != int(rule == "5763"):
        raise ValueError("Контекст или признак правила не соответствует записи")
    for key in ("wazuh_doc_id", "wazuh_index", "agent_id", "source_ip"):
        if not src.get(key):
            raise ValueError(f"Вектор без идентификатора {key}")
    return values


def collect(features, labels):
    latest = latest_labels(labels)
    seen_alerts = set()
    training = []
    all_features = []
    for hit in features:
        src = hit.get("_source") or {}
        alert_id = str(src.get("wazuh_doc_id") or "")
        if not alert_id:
            raise ValueError("Вектор без Wazuh ID")
        if alert_id in seen_alerts:
            raise ValueError(f"Повторный вектор для {alert_id}")
        seen_alerts.add(alert_id)
        values = feature_vector(hit)
        all_features.append((hit, values))
        label = latest.get(alert_id)
        if label is None:
            continue
        origin = str(label.get("source_type") or "")
        verdict = str(label.get("verdict") or "")
        # Для прототипа допускаются только явно подтверждённые контролируемые сценарии.
        if (origin not in ORIGINS or ORIGINS[origin] != verdict
                or label.get("training_status") != "verified"
                or label.get("training_eligible") is True
                or label.get("evaluation_eligible") is True):
            continue
        # Первые метки создавались по схеме v2: ID вектора изменился при
        # переходе на v3. Связь проверяем по неизменяемому Wazuh ID и
        # одновременно по исходному индексу, агенту, IP и правилу.
        if str(label.get("feature_doc_id")) != str(hit["_id"]):
            print(f"  Внимание: метка {alert_id} ссылается на старую схему признаков; "
                  "сопоставление проверяется по идентификаторам Wazuh")
        for key, item in (
            ("wazuh_index", src["wazuh_index"]),
            ("rule_id", src["rule_id"]),
            ("agent_id", src["agent_id"]),
            ("source_ip", src["source_ip"]),
        ):
            if str(label.get(key)) != str(item):
                raise ValueError(f"Несовпадение {key} у {alert_id}")
        if len(str(label.get("evidence") or "").strip()) < 20:
            raise ValueError(f"Нет достаточного основания для метки {alert_id}")
        training.append((hit["_id"], alert_id, 1 if verdict == "tp" else 0, values))
    return sorted(training, key=lambda row: row[0]), all_features


def train_local(training, store):
    counts = Counter(record[2] for record in training)
    if counts[0] < 1 or counts[1] < 1:
        raise ValueError(f"Нужны оба класса TP и FP; найдено {dict(counts)}")
    if len(training) > 200:
        raise ValueError("Этот способ предназначен только для небольшого прототипа")
    store.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(store, 0o700)
    model_file = store / "prototype.joblib"
    meta_file = store / "manifest.json"
    if model_file.exists() or meta_file.exists():
        raise FileExistsError(f"Прототип уже существует в {store}; повторно не переобучаем")
    ids = [record[0] for record in training]
    y = np.array([record[2] for record in training], dtype=np.int64)
    X = np.stack([record[3] for record in training])
    scaler = StandardScaler().fit(X)
    model = SGDClassifier(loss="log_loss", random_state=42, penalty="l2",
                          alpha=0.01, learning_rate="constant", eta0=0.005)
    sample_weights = np.asarray([len(y) / (2 * counts[int(item)]) for item in y])
    transformed = scaler.transform(X)
    rng = np.random.default_rng(42)
    for _ in range(12):
        order = rng.permutation(len(y))
        model.partial_fit(transformed[order], y[order], classes=np.array([0, 1]),
                          sample_weight=sample_weights[order])
    metadata = {
        "model_id": "prototype-v3-0001",
        "feature_version": "v3",
        "prototype": True,
        "validation_status": "not_validated",
        "approved": False,
        "created_at": now_utc(),
        "counts": {"tp": counts[1], "fp": counts[0]},
        "training_feature_ids": ids,
        "source_type": "controlled_only",
        "threshold": 0.5,
        "note": "Модель демонстрирует работу SGD; статистическая эффективность не установлена.",
    }
    payload = {"model": model, "scaler": scaler, "feature_names": list(FEATURES)}
    fd, temp_path = tempfile.mkstemp(prefix=".prototype-", suffix=".joblib", dir=store)
    os.close(fd)
    try:
        joblib.dump(payload, temp_path)
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, model_file)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    fd, temp_path = tempfile.mkstemp(prefix=".manifest-", suffix=".json", dir=store)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(metadata, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, meta_file)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    return metadata


def load_model(store):
    manifest = json.loads((store / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("prototype") is not True or manifest.get("validation_status") != "not_validated":
        raise ValueError("Ожидалась непроверенная экспериментальная модель")
    payload = joblib.load(store / "prototype.joblib")  # Только доверенный локальный файл.
    if tuple(payload["feature_names"]) != FEATURES:
        raise ValueError("Несовместимая схема модели")
    return manifest, payload


def ensure_prediction_index(client):
    if not client.indices.exists(index=PROTOTYPE_INDEX):
        client.indices.create(index=PROTOTYPE_INDEX, body=MAPPING)
        print(f"Создан отдельный индекс {PROTOTYPE_INDEX}")
    else:
        properties = client.indices.get_mapping(index=PROTOTYPE_INDEX)[PROTOTYPE_INDEX]["mappings"]
        required = MAPPING["mappings"]
        if properties.get("dynamic") != "strict" or any(
            properties.get("properties", {}).get(key, {}).get("type") != typ["type"]
            for key, typ in required["properties"].items()
        ):
            raise ValueError("Несовместимая схема индекса экспериментальных прогнозов")


def predict(client, all_features, store, write=False):
    manifest, payload = load_model(store)
    training_ids = set(manifest["training_feature_ids"])
    print("\nЭКСПЕРИМЕНТАЛЬНЫЕ ПРОГНОЗЫ (не оценка качества модели)")
    if write:
        ensure_prediction_index(client)
    created = existing = 0
    for hit, values in sorted(all_features, key=lambda item: item[0]["_id"]):
        src = hit["_source"]
        probability = float(payload["model"].predict_proba(
            payload["scaler"].transform(values.reshape(1, -1)))[0, 1])
        if not math.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError("Недопустимый результат классификатора")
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
            "model_id": manifest["model_id"],
            "feature_version": "v3",
            "prototype": True,
            "validation_status": "not_validated",
            "attack_score": round(probability, 6),
            "predicted_attack": bool(probability >= 0.5),
            "threshold": 0.5,
            "in_training_set": in_training,
        }
        doc_id = hashlib.sha256((manifest["model_id"] + "|" + hit["_index"] + "|" + hit["_id"]).encode()).hexdigest()
        try:
            client.index(index=PROTOTYPE_INDEX, id=doc_id, body=record,
                         op_type="create", refresh="wait_for")
            created += 1
        except ConflictError:
            existing += 1
    if write:
        print(f"Прогнозы: создано={created}, уже существовало={existing}")
    else:
        print("Режим просмотра: индексы не изменены")


def run(args):
    client = connect(args)
    try:
        if args.command == "train":
            features = scan_index(client, FEATURE_INDEX, args.max_records)
            labels = scan_index(client, LABEL_INDEX, args.max_records)
            training, _ = collect(features, labels)
            print(f"Найдено подтверждённых контролируемых примеров: {len(training)}")
            print(f"  TP={sum(1 for r in training if r[2] == 1)}, FP={sum(1 for r in training if r[2] == 0)}")
            meta = train_local(training, Path(args.store))
            print(f"Экспериментальная SGD-модель сохранена: {Path(args.store) / 'prototype.joblib'}")
            print(f"Статус: {meta['validation_status']}; промышленная модель НЕ активирована")
        elif args.command == "predict":
            features = scan_index(client, FEATURE_INDEX, args.max_records)
            _, all_features = collect(features, [])
            print(f"Найдено векторов SSH v3: {len(all_features)}")
            predict(client, all_features, Path(args.store), args.write)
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
    commands.add_parser("train", help="Обучить экспериментальную SGD-модель на проверенных сценариях")
    prediction = commands.add_parser("predict", help="Рассчитать прогнозы для имеющихся векторов v3")
    prediction.add_argument("--write", action="store_true", help="Сохранить прогнозы в отдельном индексе")
    args = parser.parse_args()
    try:
        run(args)
    except Exception as exc:
        parser.exit(2, f"Ошибка: {exc}\n")


if __name__ == "__main__":
    main()
