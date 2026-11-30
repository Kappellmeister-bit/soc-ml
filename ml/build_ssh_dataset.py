#!/usr/bin/env python3
# Подготовка выборок

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

FEATURE_INDEX = "soc-ml-features-v3"
LABEL_INDEX = "soc-ml-labels-v1"
FEATURES = (
    "failure_events", "unique_accounts", "distinct_source_ports",
    "events_per_minute", "max_events_10s", "event_span_seconds",
    "missing_port_events", "prior_failures_24h", "prior_successes_24h",
    "prior_distinct_accounts_24h", "prior_bruteforce_alerts_7d",
    "source_context_known", "known_automation_source", "is_password_failure_alert",
)
META = (
    "feature_doc_id", "label", "agent_id", "source_ip", "event_type",
    "feature_version", "label_source", "dataset_group",
)
COLUMNS = META + FEATURES
SOURCE_VERDICT = {"observed_attack": "tp", "observed_benign": "fp"}


def connect(args):
    from opensearchpy import OpenSearch

    ca = Path(args.ca)
    if not ca.is_file():
        raise ValueError(f"Не найден сертификат CA: {ca}")
    password = getpass(f"Пароль Indexer ({args.user}): ")
    if not password:
        raise ValueError("Пароль пуст")
    return OpenSearch(
        hosts=[{"host": args.host, "port": args.port}],
        http_auth=(args.user, password), use_ssl=True, verify_certs=True,
        ca_certs=str(ca), ssl_assert_hostname=False, timeout=30,
        max_retries=1, retry_on_timeout=True,
    )


def read_index(client, index, max_records):
    from opensearchpy import helpers

    records = []
    for hit in helpers.scan(client, index=index, query={"query": {"match_all": {}}},
                            size=200, scroll="2m", request_timeout=60):
        records.append(hit)
        if len(records) > max_records:
            raise RuntimeError(f"В {index} более {max_records} документов; проверьте --max-records")
    return records


def last_labels(hits):
    latest = {}
    for hit in hits:
        row = hit.get("_source") or {}
        alert_id = str(row.get("wazuh_doc_id") or "")
        if not alert_id:
            continue
        ordering = (str(row.get("created_at") or ""),
                    str(row.get("label_event_id") or hit.get("_id") or ""))
        if alert_id not in latest or ordering > latest[alert_id][0]:
            latest[alert_id] = (ordering, row)
    return {key: val[1] for key, val in latest.items()}


def valid_features(hit):
    src = hit.get("_source") or {}
    if src.get("feature_version") != "v3" or src.get("event_type") != "ssh_bruteforce_alert":
        raise ValueError("Несовместимая версия признаков")
    rule = str(src.get("rule_id") or "")
    if rule not in ("5712", "5763"):
        raise ValueError("Неподдерживаемое правило")
    data = src.get("features") or {}
    numbers = [float(data[name]) for name in FEATURES]
    if not all(math.isfinite(value) and value >= 0 for value in numbers):
        raise ValueError("Недопустимые числовые значения")
    (count, users, ports, rate, burst, span, missing, prior_failures, _,
     prior_users, _, known, automation, password) = numbers
    if (count < 1 or users > count or ports > count or burst > count or missing > count
            or span > 120.001 or abs(rate - count / 2) >= 0.011
            or prior_users > prior_failures or known not in (0, 1)
            or automation not in (0, 1) or automation > known or password not in (0, 1)
            or password != int(rule == "5763")):
        raise ValueError("Несогласованные признаки")
    if not all(str(src.get(name) or "") for name in
               ("agent_id", "source_ip", "wazuh_doc_id", "wazuh_index")):
        raise ValueError("Отсутствует идентификатор события")
    return numbers


def build_rows(feature_hits, label_hits, *, allow_synthetic=False):
    labels = last_labels(label_hits)
    counts = Counter()
    feats = {}
    duplicate = set()
    for hit in feature_hits:
        alert_id = str((hit.get("_source") or {}).get("wazuh_doc_id") or "")
        if alert_id in feats:
            duplicate.add(alert_id)
        feats[alert_id] = hit
    rows = []
    for alert_id, hit in sorted(feats.items()):
        counts["features"] += 1
        if alert_id in duplicate:
            counts["duplicate_features"] += 1
            continue
        label = labels.get(alert_id)
        if label is None:
            counts["without_label"] += 1
            continue
        src = hit.get("_source") or {}
        if (str(label.get("rule_id")) != str(src.get("rule_id"))
                or str(label.get("agent_id")) != str(src.get("agent_id"))
                or str(label.get("source_ip")) != str(src.get("source_ip"))
                or label.get("wazuh_index") != src.get("wazuh_index")):
            counts["mismatched_identity"] += 1
            continue
        if label.get("training_status") != "verified":
            counts["unverified"] += 1
            continue
        source = str(label.get("source_type") or "")
        verdict = str(label.get("verdict") or "")
        if source.startswith("controlled_"):
            counts["controlled_excluded"] += 1
            continue
        sources = dict(SOURCE_VERDICT)
        if allow_synthetic:
            sources.update({"synthetic_attack": "tp", "synthetic_benign": "fp"})
        if source not in sources or sources[source] != verdict:
            counts["unsupported_origin"] += 1
            continue
        if label.get("training_eligible") is not True:
            counts["not_eligible"] += 1
            continue
        if not str(label.get("evidence") or "").strip():
            counts["missing_evidence"] += 1
            continue
        try:
            numbers = valid_features(hit)
        except (ValueError, KeyError, TypeError) as exc:
            counts["invalid_features"] += 1
            continue
        group = f"{src['agent_id']}|{src['source_ip']}"
        row = {
            "feature_doc_id": hit["_id"], "label": "1" if verdict == "tp" else "0",
            "agent_id": str(src["agent_id"]), "source_ip": str(src["source_ip"]),
            "event_type": "ssh_bruteforce_alert", "feature_version": "v3",
            "label_source": "synthetic_scenario" if source.startswith("synthetic_") else source, "dataset_group": group,
        }
        row.update(zip(FEATURES, numbers))
        rows.append(row)
        counts[f"eligible_{verdict}"] += 1
    counts["total_labels"] = len(label_hits)
    counts["unique_labeled_alerts"] = len(labels)
    counts["unmatched_labels"] = len(set(labels) - set(feats))
    return rows, counts


def partition(rows, seed=42, min_train=10, min_validation=5):
    by_group = defaultdict(list)
    for row in rows:
        by_group[row["dataset_group"]].append(row)
    if len(by_group) < 2:
        raise ValueError("Требуются минимум две независимые группы agent+IP")
    total = Counter(row["label"] for row in rows)
    if any(total[label] < min_train + min_validation for label in ("0", "1")):
        raise ValueError("Для каждого класса требуется минимум 15 записей (10 train + 5 validation)")
    for label in ("0", "1"):
        if sum(any(row["label"] == label for row in group_rows)
               for group_rows in by_group.values()) < 2:
            raise ValueError(f"Для класса {label} недостаточно независимых групп")

    group_names = sorted(by_group)
    rng = random.Random(seed)
    best = None
    for _ in range(12000):
        # Разделение по группам
        chosen = {name for name in group_names if rng.random() < 0.33}
        if not chosen or len(chosen) == len(group_names):
            continue
        val = [row for name in chosen for row in by_group[name]]
        train = [row for name in group_names if name not in chosen for row in by_group[name]]
        tv = Counter(row["label"] for row in val)
        tt = Counter(row["label"] for row in train)
        if any(tv[k] < min_validation or tt[k] < min_train for k in ("0", "1")):
            continue
        score = sum(abs(tv[k] / total[k] - 1 / 3) for k in ("0", "1"))
        if best is None or score < best[0]:
            best = (score, train, val)
            if score <= 0.01:
                break
    if best is None:
        raise ValueError("Не удалось разделить независимые группы с нужным балансом классов")
    return (sorted(best[1], key=lambda row: row["feature_doc_id"]),
            sorted(best[2], key=lambda row: row["feature_doc_id"]))


def save_csv(path, rows):
    fd, temp = tempfile.mkstemp(prefix=".dataset-", suffix=".csv", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
            out = csv.DictWriter(file, fieldnames=COLUMNS, lineterminator="\n")
            out.writeheader()
            out.writerows(rows)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(client, args):
    feature_hits = read_index(client, FEATURE_INDEX, args.max_records)
    label_hits = read_index(client, LABEL_INDEX, args.max_records)
    rows, counts = build_rows(feature_hits, label_hits)
    print("\nПРОВЕРКА ОБУЧАЮЩИХ ДАННЫХ SSH v3")
    print(f"  Векторов: {counts['features']}; решений в истории: {counts['total_labels']}")
    print(f"  Подтверждённых пригодных TP: {counts['eligible_tp']}; FP: {counts['eligible_fp']}")
    print(f"  Контролируемых (исключено): {counts['controlled_excluded']}")
    for name, title in (
        ("without_label", "Без метки"), ("unverified", "Не подтверждено"),
        ("not_eligible", "Не допущено"), ("mismatched_identity", "Несовпадение ID/агента/IP"),
        ("duplicate_features", "Несколько векторов на одно предупреждение"),
        ("invalid_features", "Некорректные признаки"), ("unmatched_labels", "Метка без вектора"),
    ):
        if counts[name]:
            print(f"  {title}: {counts[name]}")
    groups = {r["dataset_group"] for r in rows}
    print(f"  Независимых групп agent+IP: {len(groups)}")
    if args.action == "audit":
        print("  Проверка завершена. Никакие файлы и индексы не изменены")
        return
    train, val = partition(rows, seed=args.seed)
    folder = Path(args.output).resolve()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    train_path, val_path = folder / "train.csv", folder / "validation.csv"
    if (train_path.exists() or val_path.exists()) and not args.overwrite:
        raise FileExistsError("Выборки уже существуют; изменение требует --overwrite")
    save_csv(train_path, train)
    save_csv(val_path, val)
    summary = {
        "built_at": datetime.now(timezone.utc).isoformat(),
        "feature_schema": "v3", "labels_index": LABEL_INDEX,
        "feature_index": FEATURE_INDEX, "split_seed": args.seed,
        "training": dict(Counter(r["label"] for r in train)),
        "validation": dict(Counter(r["label"] for r in val)),
        "training_groups": sorted({r["dataset_group"] for r in train}),
        "validation_groups": sorted({r["dataset_group"] for r in val}),
        "train_sha256": fingerprint(train_path),
        "validation_sha256": fingerprint(val_path),
        "note": "Контрольная выборка используется для проверки кандидата; независимая оценка требует отдельных данных.",
    }
    manifest = folder / "manifest.json"
    fd, temp = tempfile.mkstemp(prefix=".dataset-", suffix=".json", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(summary, file, ensure_ascii=False, indent=2)
            file.write("\n")
        os.chmod(temp, 0o600)
        os.replace(temp, manifest)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    print(f"  Обучение: {len(train)}; контроль: {len(val)}")
    print(f"  Выборки сохранены: {train_path}, {val_path}")
    print("  Кандидат модели автоматически не обучался и не активировался")


def cli():
    p = argparse.ArgumentParser(description="Подготовка выборок")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", default=9200, type=int)
    p.add_argument("--user", default="admin")
    p.add_argument("--ca", default="/etc/wazuh-indexer/certs/root-ca.pem")
    p.add_argument("--max-records", default=100000, type=int)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("audit", help="Только проверить доступные векторы и метки")
    exp = sub.add_parser("export", help="Создать train.csv и validation.csv")
    exp.add_argument("--output", default="/var/lib/soc-ml/datasets-v3")
    exp.add_argument("--seed", default=42, type=int)
    exp.add_argument("--overwrite", action="store_true")
    return p.parse_args()


def main():
    args = cli()
    client = connect(args)
    try:
        run(client, args)
    finally:
        client.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, FileExistsError, OSError) as exc:
        raise SystemExit(f"Ошибка: {exc}") from exc
