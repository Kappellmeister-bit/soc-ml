#!/usr/bin/env python3
"""Подготовка размеченных CSV из Windows-событий 4625 в Wazuh Indexer.

Исходные записи доступны только для чтения; обучение здесь не выполняется.
"""

import argparse
import csv
import math
import os
from collections import Counter
from getpass import getpass
from pathlib import Path

from opensearchpy import OpenSearch, helpers

FEATURE_INDEX = "soc-ml-features-v1"
LABEL_INDEX = "soc-ml-labels-v1"
EXPECTED_TYPE = "windows_failed_logon"
EXPECTED_VERSION = "v1"
FEATURE_NAMES = (
    "failed_attempts",
    "unique_accounts",
    "avg_attempts_per_minute",
    "max_attempts_10s",
    "time_span_seconds",
    "is_loopback",
    "source_ip_missing",
    "interactive_logons",
)
FIELDS = (
    "feature_doc_id", "label", "window_start", "agent_id", "source_ip",
    "event_type", "feature_version", "label_source", *FEATURE_NAMES
)


def connect():
    client = OpenSearch(
        hosts=[{"host": "127.0.0.1", "port": 9200}],
        http_auth=("admin", getpass("Пароль администратора Wazuh Indexer: ")),
        use_ssl=True,
        verify_certs=True,
        ca_certs="/etc/wazuh-indexer/certs/root-ca.pem",
        ssl_assert_hostname=False,
        timeout=30,
    )
    if not client.ping():
        raise RuntimeError("Нет соединения с Wazuh Indexer")
    return client


def chunks(items, n=200):
    for offset in range(0, len(items), n):
        yield items[offset:offset + n]


def validated_row(feature_id, label_document, feature_document):
    label = label_document.get("label")
    if type(label) is not int or label not in (0, 1):
        raise ValueError("Метка должна быть числом 0 или 1")
    if label_document.get("event_type") != EXPECTED_TYPE:
        raise ValueError("Неверный тип события в метке")
    if label_document.get("feature_version") != EXPECTED_VERSION:
        raise ValueError("Неверная версия признаков в метке")
    if feature_document.get("event_type") != EXPECTED_TYPE:
        raise ValueError("Неверный тип события в признаках")
    if feature_document.get("feature_version") != EXPECTED_VERSION:
        raise ValueError("Неверная версия набора признаков")
    if not feature_document.get("window_start"):
        raise ValueError("Отсутствует начало временного окна")

    vector = feature_document.get("features") or {}
    row = {
        "feature_doc_id": feature_id,
        "label": label,
        "window_start": feature_document["window_start"],
        "agent_id": feature_document.get("agent_id", ""),
        "source_ip": feature_document.get("source_ip", ""),
        "event_type": EXPECTED_TYPE,
        "feature_version": EXPECTED_VERSION,
        "label_source": label_document.get("label_source", ""),
    }
    for name in FEATURE_NAMES:
        value = vector.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Отсутствует числовой признак: {name}")
        if not math.isfinite(value):
            raise ValueError(f"Неконечное значение признака: {name}")
        row[name] = value
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", default="/opt/soc-ml/data/labeled_windows_v1.csv",
        help="Путь CSV (содержит IP-адреса источников)",
    )
    args = parser.parse_args()
    client = connect()
    for name in (FEATURE_INDEX, LABEL_INDEX):
        if not client.indices.exists(index=name):
            raise RuntimeError(f"Не найден индекс: {name}")

    label_docs = {}
    duplicate_labels = 0
    invalid_labels = 0
    for hit in helpers.scan(
        client, index=LABEL_INDEX,
        query={"query": {"match_all": {}}},
        size=200, scroll="2m", clear_scroll=True,
        request_timeout=60,
    ):
        label = hit.get("_source", {})
        feature_id = label.get("feature_doc_id")
        if not isinstance(feature_id, str) or not feature_id:
            invalid_labels += 1
            continue
        if feature_id in label_docs:
            duplicate_labels += 1
            continue
        label_docs[feature_id] = label

    rows, missing, rejected = [], [], []
    for batch in chunks(list(label_docs)):
        reply = client.mget(index=FEATURE_INDEX, body={"ids": batch})
        for doc in reply.get("docs", []):
            doc_id = doc["_id"]
            if not doc.get("found"):
                missing.append(doc_id)
                continue
            try:
                rows.append(validated_row(doc_id, label_docs[doc_id], doc["_source"]))
            except ValueError as exc:
                rejected.append((doc_id, str(exc)))

    rows.sort(key=lambda row: (row["window_start"], row["feature_doc_id"]))
    counts = Counter(row["label"] for row in rows)
    print(f"Документов с метками:            {len(label_docs)}")
    print(f"Корректных примеров:      {len(rows)}")
    print(f"  Нормальные события (0):         {counts[0]}")
    print(f"  Атаки (1):         {counts[1]}")
    print(f"Отсутствующих документов признаков:  {len(missing)}")
    print(f"Отклонено несогласованных записей:   {len(rejected)}")
    print(f"Повторные ссылки на метки: {duplicate_labels}")
    print(f"Метки без ID признаков:  {invalid_labels}")
    for doc_id in missing[:3]:
        print(f"  Отсутствует ID признаков: {doc_id[:16]}...")
    for doc_id, reason in rejected[:3]:
        print(f"  Отклонено {doc_id[:16]}...: {reason}")

    if not rows:
        print("Нет корректных размеченных данных для экспорта.")
        return

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Файл доступен только владельцу; при записи не ослабляем права доступа.
    fd = os.open(str(output), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Экспортировано: {output} (права 0600)")
    if counts[0] == 0 or counts[1] == 0:
        print("Для обучения необходимы примеры обоих классов.")
    elif min(counts.values()) < 20:
        print("Примеры обоих классов есть, но их недостаточно для проверки качества.")
    else:
        print("Примеров достаточно для предварительного разделения; учитывайте разнообразие сценариев.")


if __name__ == "__main__":
    main()
