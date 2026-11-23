#!/usr/bin/env python3
"""Выполнение прогнозов для предупреждений SSH на основе одобренной версии модели."""
import argparse
import hashlib
import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from opensearchpy import ConflictError, OpenSearch, helpers

FEATURE_INDEX = "soc-ml-features-v3"
PREDICTION_INDEX = "soc-ml-predictions-v1"
DEFAULT_STORE = "/var/lib/soc-ml/ssh-model-v3"
FEATURES = (
    "failure_events", "unique_accounts", "distinct_source_ports",
    "events_per_minute", "max_events_10s", "event_span_seconds",
    "missing_port_events",
    "prior_failures_24h", "prior_successes_24h", "prior_distinct_accounts_24h",
    "prior_bruteforce_alerts_7d", "source_context_known", "known_automation_source",
    "is_password_failure_alert",
)


def indexer():
    password_path = Path(os.getenv("SOCML_INDEXER_PASSWORD_FILE", "/etc/soc-ml/indexer-password"))
    password = password_path.read_text(encoding="utf-8").strip()
    if not password:
        raise ValueError("Пароль Wazuh Indexer отсутствует")
    return OpenSearch(
        hosts=[{"host": os.getenv("SOCML_INDEXER_HOST", "127.0.0.1"), "port": 9200}],
        http_auth=(os.getenv("SOCML_INDEXER_USER", "socml-worker"), password),
        use_ssl=True, verify_certs=True,
        ca_certs=os.getenv("SOCML_INDEXER_CA", "/etc/soc-ml/root-ca.pem"),
        ssl_assert_hostname=False, timeout=30, max_retries=2, retry_on_timeout=True,
    )


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load_active(store):
    store = Path(store)
    state_file = store / "active.json"
    if not state_file.is_file():
        return None
    state = json.loads(state_file.read_text(encoding="utf-8"))
    version = state.get("active_version")
    if not version:
        return None
    if not isinstance(version, str) or not __import__("re").fullmatch(r"v[0-9]{4}", version):
        raise ValueError("Некорректная активная версия модели")
    meta_path = store / "versions" / f"{version}.json"
    model_path = store / "versions" / f"{version}.joblib"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("version") != version or not meta.get("approved") or meta.get("feature_version") != "v3":
        raise ValueError("Активная модель не одобрена или несовместима со схемой SSH v3")
    # Файлы joblib могут исполнять код при загрузке. Используется только локальный доверенный реестр.
    payload = joblib.load(model_path)
    if tuple(payload.get("feature_names", ())) != FEATURES:
        raise ValueError("Названия или порядок признаков модели не соответствуют SSH v3")
    threshold = float(payload.get("threshold", 0.5))
    if not math.isfinite(threshold) or not 0 < threshold < 1:
        raise ValueError("Некорректный порог классификации")
    if not hasattr(payload.get("model"), "predict_proba") or not hasattr(payload.get("scaler"), "transform"):
        raise ValueError("Файл не содержит корректную модель и нормализатор")
    return version, payload, threshold


def feature_docs(client, limit):
    query = {
        "query": {"bool": {"filter": [
            {"term": {"feature_version": "v3"}},
            {"term": {"event_type": "ssh_bruteforce_alert"}},
        ]}},
        "_source": ["timestamp", "wazuh_index", "wazuh_doc_id", "wazuh_alert_id",
                    "feature_version", "agent_name", "source_ip", "features"],
    }
    result = []
    for hit in helpers.scan(client, index=FEATURE_INDEX, query=query, size=200,
                            scroll="2m", clear_scroll=True, request_timeout=60):
        result.append(hit)
        if len(result) > limit:
            raise ValueError("Превышен лимит записей: уменьшите выборку или увеличьте --limit")
    return sorted(result, key=lambda x: (x["_index"], x["_id"]))


def vector_from(doc):
    if doc.get("feature_version") != "v3":
        raise ValueError("Несовместимая версия признаков")
    raw = doc.get("features") or {}
    values = np.array([float(raw[name]) for name in FEATURES], dtype=np.float64).reshape(1, -1)
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError("Признаки содержат недопустимые значения")
    return values


def run(client, store, write=False, limit=5000):
    docs = feature_docs(client, limit)
    print(f"Найдено векторов SSH: {len(docs)}")
    loaded = load_active(store)
    if loaded is None:
        print("Активной модели SSH нет. Прогнозы не сформированы.")
        return {"features": len(docs), "written": 0, "model": None}
    version, payload, threshold = loaded
    print(f"Активная версия: {version}")
    created = existing = 0
    for item in docs:
        raw = item["_source"]
        if not raw.get("wazuh_doc_id") or not raw.get("wazuh_index"):
            raise ValueError(f"Нет ссылки на исходное предупреждение: {item['_id']}")
        vec = vector_from(raw)
        prob = float(payload["model"].predict_proba(payload["scaler"].transform(vec))[0, 1])
        if not math.isfinite(prob) or prob < 0 or prob > 1:
            raise ValueError("Модель вернула недопустимую вероятность")
        event_id = hashlib.sha256(f"{version}|{item['_index']}|{item['_id']}".encode()).hexdigest()
        record = {
            "timestamp": utcnow(),
            "feature_doc_id": item["_id"],
            "feature_index": item["_index"],
            "wazuh_doc_id": raw["wazuh_doc_id"],
            "wazuh_index": raw["wazuh_index"],
            "wazuh_alert_id": raw.get("wazuh_alert_id", ""),
            "agent_name": raw.get("agent_name", ""),
            "source_ip": raw.get("source_ip") or None,
            "feature_version": "v3",
            "model_version": version,
            "attack_probability": round(prob, 6),
            "predicted_attack": bool(prob >= threshold),
            "threshold": threshold,
        }
        print(json.dumps({"wazuh_doc_id": raw["wazuh_doc_id"], "model": version,
                          "probability": record["attack_probability"]}, ensure_ascii=False))
        if write:
            try:
                client.index(index=PREDICTION_INDEX, id=event_id, body=record,
                             op_type="create", refresh="wait_for")
                created += 1
            except ConflictError:
                existing += 1
    print(f"Результат: новых={created}, существующих={existing}")
    if not write:
        print("Предварительный просмотр: записи не изменены")
    return {"features": len(docs), "written": created, "model": version}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", default=DEFAULT_STORE)
    parser.add_argument("--limit", type=int, default=5000)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit должен быть положительным")
    run(indexer(), args.store, args.write, args.limit)


if __name__ == "__main__":
    main()
