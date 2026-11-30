#!/usr/bin/env python3
# Проверка меток

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from getpass import getpass
import math
from pathlib import Path
from uuid import uuid4

FEATURE_INDEX = "soc-ml-features-v3"
LABEL_INDEX = "soc-ml-labels-v1"
ALERT_INDEX = "wazuh-alerts-*"
RULES = {"5712", "5763"}
FEATURE_NAMES = (
    "failure_events", "unique_accounts", "distinct_source_ports",
    "events_per_minute", "max_events_10s", "event_span_seconds",
    "missing_port_events",
    "prior_failures_24h", "prior_successes_24h", "prior_distinct_accounts_24h",
    "prior_bruteforce_alerts_7d", "source_context_known", "known_automation_source",
    "is_password_failure_alert",
)
ORIGINS = {
    "controlled_attack": "tp",
    "controlled_benign": "fp",
    "observed_attack": "tp",
    "observed_benign": "fp",
    "synthetic_attack": "tp",
    "synthetic_benign": "fp",
}
MAPPING = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {
        "dynamic": "strict",
        "properties": {
            "label_event_id": {"type": "keyword"},
            "wazuh_doc_id": {"type": "keyword"},
            "wazuh_index": {"type": "keyword"},
            "wazuh_alert_id": {"type": "keyword"},
            "feature_doc_id": {"type": "keyword"},
            "rule_id": {"type": "keyword"},
            "agent_id": {"type": "keyword"},
            "source_ip": {"type": "keyword"},
            "verdict": {"type": "keyword"},
            "source_type": {"type": "keyword"},
            "evidence": {"type": "text", "index": False},
            "verified_by": {"type": "keyword"},
            "training_status": {"type": "keyword"},
            "training_eligible": {"type": "boolean"},
            "evaluation_eligible": {"type": "boolean"},
            "created_at": {"type": "date"},
        },
    },
}


def connect(args):
    from opensearchpy import OpenSearch

    ca = Path(args.ca)
    if not ca.is_file():
        raise ValueError(f"Не найден доверенный сертификат CA: {ca}")
    password = getpass(f"Пароль пользователя Indexer ({args.user}): ")
    if not password:
        raise ValueError("Не указан пароль Indexer")
    return OpenSearch(
        hosts=[{"host": args.host, "port": args.port}],
        http_auth=(args.user, password), use_ssl=True, verify_certs=True,
        ca_certs=str(ca), ssl_assert_hostname=False,
        timeout=30, max_retries=1, retry_on_timeout=True,
    )


def ensure_index(client):
    if client.indices.exists(index=LABEL_INDEX):
        actual = client.indices.get_mapping(index=LABEL_INDEX)[LABEL_INDEX]["mappings"]
        expected = MAPPING["mappings"]
        if actual.get("dynamic") != "strict":
            raise RuntimeError("У существующего индекса отключена строгая схема")
        properties = actual.get("properties") or {}
        for key, typ in expected["properties"].items():
            if properties.get(key, {}).get("type") != typ["type"]:
                raise RuntimeError(f"Несовместимое поле {key} в {LABEL_INDEX}")
        print(f"Индекс {LABEL_INDEX} уже существует; схема проверена")
    else:
        client.indices.create(index=LABEL_INDEX, body=MAPPING)
        print(f"Создан индекс {LABEL_INDEX}; новые разрешения не выдавались")


def single_feature(client, alert_id):
    response = client.search(index=FEATURE_INDEX, body={
        "size": 3, "query": {"term": {"wazuh_doc_id": alert_id}},
    })
    hits = response.get("hits", {}).get("hits", [])
    if len(hits) != 1:
        raise ValueError(f"Для предупреждения найдено векторов: {len(hits)}; требуется ровно один")
    feature = hits[0]
    src = feature.get("_source") or {}
    if src.get("feature_version") != "v3" or src.get("event_type") != "ssh_bruteforce_alert":
        raise ValueError("Неподдерживаемая версия или тип SSH-признаков")
    if str(src.get("rule_id")) not in RULES or not src.get("agent_id") or not src.get("source_ip"):
        raise ValueError("Недостаточно атрибутов источника SSH")
    fields = src.get("features") or {}
    try:
        values = [float(fields[name]) for name in FEATURE_NAMES]
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Отсутствуют необходимые числовые признаки") from exc
    if any(not math.isfinite(x) or x < 0 for x in values):
        raise ValueError("Некорректные числовые признаки")
    n, unique, ports, rate, burst, span, missing = values[:7]
    if n < 1 or unique > n or ports > n or burst > n or missing > n or span > 120.001 or abs(rate - n / 2) >= 0.011:
        raise ValueError("Несогласованные числовые признаки")
    if any(value not in (0, 1) for value in values[-3:]):
        raise ValueError("Некорректные двоичные признаки")
    if values[12] > values[11]:
        raise ValueError("Несогласованные признаки источника")
    if values[9] > values[7]:
        raise ValueError("Исторических аккаунтов больше, чем неудач")
    if values[-1] != int(str(src.get("rule_id")) == "5763"):
        raise ValueError("Признак типа предупреждения не соответствует правилу")
    return feature


def single_alert(client, alert_id):
    response = client.search(index=ALERT_INDEX, body={
        "size": 2, "query": {"ids": {"values": [alert_id]}},
    })
    hits = response.get("hits", {}).get("hits", [])
    if len(hits) != 1:
        raise ValueError(f"Найдено исходных предупреждений: {len(hits)}; требуется ровно одно")
    return hits[0]


def verify_link(feature, alert):
    f = feature["_source"]
    a = alert["_source"]
    rule = str((a.get("rule") or {}).get("id") or "")
    agent = str((a.get("agent") or {}).get("id") or "")
    source = str((a.get("data") or {}).get("srcip") or "")
    if (feature["_source"].get("wazuh_doc_id") != alert["_id"]
            or f.get("wazuh_index") != alert["_index"]
            or rule != str(f["rule_id"])
            or agent != str(f["agent_id"])
            or source != str(f["source_ip"])):
        raise ValueError("Вектор не совпадает с исходным предупреждением Wazuh")


def recent_labels(client, alert_id):
    if not client.indices.exists(index=LABEL_INDEX):
        return []
    result = client.search(index=LABEL_INDEX, body={
        "size": 100, "query": {"term": {"wazuh_doc_id": alert_id}},
        "sort": [{"created_at": {"order": "asc"}}, {"label_event_id": {"order": "asc"}}],
    })
    if result["hits"]["total"]["value"] > 100:
        raise RuntimeError("Слишком много решений: нужна постраничная проверка")
    return [hit["_source"] for hit in result["hits"]["hits"]]


def inspect(client, args):
    feature = single_feature(client, args.alert_id)
    alert = single_alert(client, args.alert_id)
    verify_link(feature, alert)
    f = feature["_source"]
    print("\nПРЕДУПРЕЖДЕНИЕ")
    print(f"  Wazuh ID: {args.alert_id}")
    print(f"  Правило: {f['rule_id']}; агент: {f['agent_name']} ({f['agent_id']})")
    print(f"  IP источника: {f['source_ip']}")
    print(f"  Вектор: {feature['_id']}")
    for key in FEATURE_NAMES:
        print(f"    {key}: {f['features'][key]}")
    history = recent_labels(client, args.alert_id)
    print(f"  Записей подтверждения: {len(history)}")
    if history:
        latest = history[-1]
        print(f"  Последняя метка: {latest['verdict']}; источник: {latest['source_type']}")
        print(f"  Для обучения: {latest['training_eligible']}")
    return feature, alert


def verify(client, args):
    feature, alert = inspect(client, args)
    if args.verdict != ORIGINS[args.source_type]:
        raise ValueError("Метка TP/FP противоречит указанному происхождению")
    evidence = " ".join(args.evidence.strip().split())
    if len(evidence) < 20 or len(evidence) > 1000:
        raise ValueError("Основание должно содержать от 20 до 1000 символов")
    controlled = args.source_type.startswith("controlled_")
    if controlled and args.allow_training:
        raise ValueError("Контролируемые сценарии пока нельзя добавлять в обучение")
    if args.allow_training and not args.source_type.startswith("observed_"):
        raise ValueError("Неопознанный источник для обучения")
    f, a = feature["_source"], alert["_source"]
    event_id = uuid4().hex
    record = {
        "label_event_id": event_id,
        "wazuh_doc_id": args.alert_id,
        "wazuh_index": alert["_index"],
        "wazuh_alert_id": str(a.get("id") or ""),
        "feature_doc_id": feature["_id"],
        "rule_id": str(f["rule_id"]),
        "agent_id": str(f["agent_id"]),
        "source_ip": str(f["source_ip"]),
        "verdict": args.verdict,
        "source_type": args.source_type,
        "evidence": evidence,
        "verified_by": args.user,
        "training_status": "verified",
        "training_eligible": bool(args.allow_training),
        "evaluation_eligible": False,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
    }
    print("\nПРОВЕРКА МЕТКИ")
    print(f"  Итог: {record['verdict']}; происхождение: {record['source_type']}")
    print(f"  Основание: {record['evidence']}")
    print(f"  Для обучения: {record['training_eligible']}; для независимой оценки: нет")
    if not args.write:
        print("  Предпросмотр: ничего не записано. Для сохранения добавьте --write")
        return
    if not client.indices.exists(index=LABEL_INDEX):
        raise ValueError(f"Индекс {LABEL_INDEX} не создан; запустите init")
    client.index(index=LABEL_INDEX, id=event_id, body=record,
                 op_type="create", refresh="wait_for")
    print(f"  Сохранена новая запись: {event_id}")
    print("  Предыдущие записи и исходные события не изменены")


def audit(client):
    from opensearchpy import helpers

    if not client.indices.exists(index=LABEL_INDEX):
        print("Индекс меток ещё не создан")
        return
    latest = {}
    counts = Counter()
    for hit in helpers.scan(client, index=LABEL_INDEX,
                            query={"query": {"match_all": {}}}, size=200, scroll="2m"):
        src = hit.get("_source") or {}
        key = str(src.get("wazuh_doc_id") or "")
        if not key:
            continue
        counts["records"] += 1
        order = (str(src.get("created_at") or ""), str(src.get("label_event_id") or ""))
        if key not in latest or order > latest[key][0]:
            latest[key] = (order, src)
    groups = defaultdict(set)
    print("\nПРОВЕРКА ПОДТВЕРЖДЁННЫХ МЕТОК")
    for _, label in latest.values():
        status = label.get("training_status")
        verdict = label.get("verdict")
        if status != "verified" or verdict not in ("tp", "fp"):
            counts["unusable"] += 1
            continue
        counts[f"verified_{verdict}"] += 1
        if label.get("training_eligible") is True:
            counts[f"train_{verdict}"] += 1
            groups[verdict].add((str(label.get("agent_id")), str(label.get("source_ip"))))
        else:
            counts["excluded"] += 1
        if label.get("evaluation_eligible") is True:
            counts["evaluation"] += 1
    print(f"  Записей истории: {counts['records']}")
    print(f"  Различных предупреждений: {len(latest)}")
    print(f"  Подтверждено TP: {counts['verified_tp']}; FP: {counts['verified_fp']}")
    print(f"  Исключено из обучения: {counts['excluded']}")
    print(f"  Готово для обучения TP: {counts['train_tp']}; FP: {counts['train_fp']}")
    print(f"  Независимых групп TP: {len(groups['tp'])}; FP: {len(groups['fp'])}")
    print(f"  Допущено к независимой оценке: {counts['evaluation']}")
    print("  Исходные индексы не изменены")


def parser_config():
    parser = argparse.ArgumentParser(description="Проверка меток")
    parser.add_argument("--host", default="127.0.0.1", help="Wazuh Indexer")
    parser.add_argument("--port", type=int, default=9200)
    parser.add_argument("--user", default="admin", help="Учетная запись с правами Indexer")
    parser.add_argument("--ca", default="/etc/wazuh-indexer/certs/root-ca.pem")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("init", help="Создать строго типизированный индекс меток")
    inspection = commands.add_parser("inspect", help="Проверить связь предупреждения и вектора")
    inspection.add_argument("--alert-id", required=True)
    check = commands.add_parser("verify", help="Вручную подтвердить TP/FP с указанием основания")
    check.add_argument("--alert-id", required=True)
    check.add_argument("--verdict", required=True, choices=("tp", "fp"))
    check.add_argument("--source-type", required=True, choices=tuple(ORIGINS))
    check.add_argument("--evidence", required=True, help="Проверенное основание для метки")
    check.add_argument("--allow-training", action="store_true", help="Разрешить обучающую выборку для наблюдаемого случая")
    check.add_argument("--write", action="store_true", help="Создать новую запись в Indexer")
    commands.add_parser("audit", help="Подсчитать подтверждённые метки")
    return parser


def main():
    args = parser_config().parse_args()
    client = connect(args)
    try:
        if args.action == "init":
            ensure_index(client)
        elif args.action == "inspect":
            inspect(client, args)
        elif args.action == "verify":
            verify(client, args)
        elif args.action == "audit":
            audit(client)
    finally:
        client.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(f"Ошибка: {exc}") from exc
