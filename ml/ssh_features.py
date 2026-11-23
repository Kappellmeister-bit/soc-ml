#!/usr/bin/env python3
"""Извлечение признаков SSH для коррелированных предупреждений Wazuh."""

import argparse
import hashlib
import json
import os
import re
from ipaddress import ip_address
from datetime import datetime, timedelta, timezone
from pathlib import Path

from opensearchpy import ConflictError, OpenSearch, helpers

SOURCE_INDEX = "wazuh-alerts-*"
FEATURE_INDEX = "soc-ml-features-v3"
WINDOW_SECONDS = 120
ALERT_TO_SOURCE = {"5712": "5710", "5763": "5760"}
PASSWORD_LOG = re.compile(
    r"\bFailed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)\b"
)
INVALID_USER_LOG = re.compile(
    r"\bInvalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)\b"
)


def parse_time(value):
    value = str(value).replace("Z", "+00:00")
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("У времени события отсутствует часовой пояс")
    return result.astimezone(timezone.utc)


def iso_time(value):
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_client():
    path = Path(os.getenv("SOCML_INDEXER_PASSWORD_FILE", "/etc/soc-ml/indexer-password"))
    password = path.read_text(encoding="utf-8").strip()
    if not password:
        raise ValueError(f"Пустой пароль Indexer: {path}")
    client = OpenSearch(
        hosts=[{"host": os.getenv("SOCML_INDEXER_HOST", "127.0.0.1"), "port": 9200}],
        http_auth=(os.getenv("SOCML_INDEXER_USER", "socml-worker"), password),
        use_ssl=True, verify_certs=True,
        ca_certs=os.getenv("SOCML_INDEXER_CA", "/etc/soc-ml/root-ca.pem"),
        ssl_assert_hostname=False,
        timeout=30, max_retries=2, retry_on_timeout=True,
    )
    return client


def scan(client, filters):
    query = {
        "query": {"bool": {"filter": filters}},
        "_source": ["id", "timestamp", "rule.id", "rule.frequency", "agent.id",
                    "agent.name", "data.srcip", "data.srcuser", "data.dstuser",
                    "data.srcport", "full_log"],
    }
    yield from helpers.scan(client, index=SOURCE_INDEX, query=query, size=200,
                            scroll="2m", clear_scroll=True, request_timeout=60)


def find_alerts(client, days, settle_seconds, limit):
    now = datetime.now(timezone.utc)
    filters = [
        {"terms": {"rule.id": list(ALERT_TO_SOURCE)}},
        {"range": {"timestamp": {"gte": iso_time(now - timedelta(days=days)),
                                   "lte": iso_time(now - timedelta(seconds=settle_seconds))}}},
    ]
    alerts = []
    for hit in scan(client, filters):
        alerts.append(hit)
        if len(alerts) > limit:
            raise RuntimeError(f"Найдено более {limit} предупреждений; сузьте период --days")
    return sorted(alerts, key=lambda h: (h.get("_source", {}).get("timestamp", ""), h.get("_id", "")))


def find_events(client, alert, event_limit):
    src = alert["_source"]
    rule_id = str((src.get("rule") or {}).get("id") or "")
    if rule_id not in ALERT_TO_SOURCE:
        raise ValueError(f"Неизвестное правило корреляции: {rule_id}")
    source_rule = ALERT_TO_SOURCE[rule_id]
    agent_id = str((src.get("agent") or {}).get("id") or "")
    source_ip = str((src.get("data") or {}).get("srcip") or "")
    if not agent_id or not source_ip or source_ip == "-":
        raise ValueError(f"У предупреждения {alert['_id']} отсутствует agent.id или data.srcip")
    end = parse_time(src["timestamp"])
    start = end - timedelta(seconds=WINDOW_SECONDS)
    filters = [
        {"term": {"rule.id": source_rule}},
        {"term": {"agent.id": agent_id}},
        {"term": {"data.srcip": source_ip}},
        {"range": {"timestamp": {"gte": iso_time(start), "lte": iso_time(end)}}},
    ]
    events = []
    for hit in scan(client, filters):
        item = hit.get("_source") or {}
        if (str((item.get("rule") or {}).get("id")) != source_rule
                or str((item.get("agent") or {}).get("id")) != agent_id
                or str((item.get("data") or {}).get("srcip")) != source_ip):
            continue
        events.append(hit)
        if len(events) > event_limit:
            raise RuntimeError(f"Более {event_limit} событий для {alert['_id']}; увеличьте --event-limit")
    events.sort(key=lambda h: (parse_time(h["_source"]["timestamp"]), h["_index"], h["_id"]))
    return events, start, end


def account_and_port(event_data, full_log, expected_ip):
    """Извлечение данных из полей события с ограниченным резервом по full_log."""
    name = event_data.get("srcuser") or event_data.get("dstuser")
    port = event_data.get("srcport")
    if name in (None, "", "-") or port in (None, "", "-"):
        match = PASSWORD_LOG.search(full_log or "") or INVALID_USER_LOG.search(full_log or "")
        if match and match.group("ip") == expected_ip:
            if name in (None, "", "-"):
                name = match.group("user")
            if port in (None, "", "-"):
                port = match.group("port")
    return name, port


def max_burst(times, seconds=10):
    left = maximum = 0
    for right, point in enumerate(times):
        while (point - times[left]).total_seconds() >= seconds:
            left += 1
        maximum = max(maximum, right - left + 1)
    return maximum


def make_document(alert, events, start, end, historic):
    src = alert["_source"]
    data = src.get("data") or {}
    agent = src.get("agent") or {}
    times = [parse_time(event["_source"]["timestamp"]) for event in events]
    users = set()
    ports = set()
    missing_ports = 0
    evidence = []
    for event in events:
        item = event["_source"]
        event_data = item.get("data") or {}
        name, port = account_and_port(event_data, item.get("full_log"), str(data.get("srcip") or ""))
        if name and name != "-":
            users.add(str(name))
        if port not in (None, "", "-"):
            ports.add(str(port))
        else:
            missing_ports += 1
        evidence.append({
            "wazuh_doc_id": event["_id"],
            "wazuh_index": event["_index"],
            "timestamp": iso_time(parse_time(item["timestamp"])),
        })
    count = len(events)
    alert_rule = str((src.get("rule") or {}).get("id") or "")
    feature_id = hashlib.sha256(
        f"ssh-{alert_rule}-v3|{alert['_index']}|{alert['_id']}".encode("utf-8")
    ).hexdigest()
    return feature_id, {
        "timestamp": iso_time(end),
        "created_at": iso_time(datetime.now(timezone.utc)),
        "feature_version": "v3",
        "event_type": "ssh_bruteforce_alert",
        "wazuh_index": alert["_index"],
        "wazuh_doc_id": alert["_id"],
        "wazuh_alert_id": str(src.get("id") or ""),
        "rule_id": alert_rule,
        "rule_frequency": int((src.get("rule") or {}).get("frequency") or 0),
        "agent_id": str(agent.get("id") or ""),
        "agent_name": str(agent.get("name") or ""),
        "source_ip": str(data.get("srcip") or ""),
        "window_start": iso_time(start),
        "window_end": iso_time(end),
        "window_seconds": WINDOW_SECONDS,
        "source_event_count": count,
        "source_events": evidence,
        "features": {
            "failure_events": count,
            "unique_accounts": len(users),
            "distinct_source_ports": len(ports),
            "events_per_minute": round(count / (WINDOW_SECONDS / 60), 4),
            "max_events_10s": max_burst(times) if times else 0,
            "event_span_seconds": round((times[-1] - times[0]).total_seconds(), 3) if len(times) > 1 else 0.0,
            "missing_port_events": missing_ports,
            "is_password_failure_alert": int(alert_rule == "5763"),
            **historic,
        },
    }


def history_events(client, alert, start, lookback, rules, limit):
    """События до текущего окна: история не включает исследуемое срабатывание."""
    src = alert["_source"]
    filters = [
        {"terms": {"rule.id": list(rules)}},
        {"term": {"agent.id": str(src["agent"]["id"])}},
        {"term": {"data.srcip": str(src["data"]["srcip"])}},
        {"range": {"timestamp": {
            "gte": iso_time(start - lookback), "lt": iso_time(start),
        }}},
    ]
    found = []
    for hit in scan(client, filters):
        row = hit.get("_source") or {}
        if (str((row.get("agent") or {}).get("id") or "") != str(src["agent"]["id"])
                or str((row.get("data") or {}).get("srcip") or "") != str(src["data"]["srcip"])
                or str((row.get("rule") or {}).get("id") or "") not in rules):
            continue
        event_time = parse_time(row["timestamp"])
        if not start - lookback <= event_time < start:
            continue
        found.append(hit)
        if len(found) > limit:
            raise RuntimeError(f"История превышает {limit} событий для {alert['_id']}; "
                               "измените --history-limit")
    return found


def load_source_registry(path):
    """Учитываем только контекст, официально зафиксированный до события."""
    if not path.is_file():
        return []
    content = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(content, dict) or not isinstance(content.get("sources"), list):
        raise ValueError("Реестр источников: требуется объект с массивом sources")
    result = []
    for row in content["sources"]:
        if not isinstance(row, dict) or not all(row.get(x) for x in
                                                ("agent_id", "source_ip", "kind", "recorded_at", "valid_from")):
            raise ValueError("Реестр источников: отсутствуют обязательные поля")
        if row["kind"] not in ("automation", "other"):
            raise ValueError("Реестр источников: kind должен быть automation или other")
        ip = str(ip_address(row["source_ip"]))
        recorded_at = parse_time(row["recorded_at"])
        valid_from = parse_time(row["valid_from"])
        valid_until = parse_time(row["valid_until"]) if row.get("valid_until") else None
        if valid_until and valid_until <= valid_from:
            raise ValueError("Реестр источников: недопустимый срок действия")
        result.append({"agent_id": str(row["agent_id"]), "source_ip": ip,
                       "kind": row["kind"], "recorded_at": recorded_at,
                       "valid_from": valid_from, "valid_until": valid_until})
    return result


def source_context(registry, agent_id, source_ip, start):
    matched = [r for r in registry
               if r["agent_id"] == agent_id and r["source_ip"] == source_ip
               and r["recorded_at"] <= start and r["valid_from"] <= start
               and (r["valid_until"] is None or start < r["valid_until"])]
    if len(matched) > 1:
        raise ValueError("Для источника найдено несколько действующих записей реестра")
    if not matched:
        return 0, 0
    return 1, int(matched[0]["kind"] == "automation")


def history_features(client, alert, start, limit, registry):
    recent = history_events(client, alert, start, timedelta(hours=24),
                            {"5710", "5760", "5715"}, limit)
    older_alerts = history_events(client, alert, start, timedelta(days=7),
                                  set(ALERT_TO_SOURCE), limit)
    failures = 0
    successes = 0
    accounts = set()
    src_ip = str(alert["_source"]["data"]["srcip"])
    for hit in recent:
        row = hit["_source"]
        rule = str((row.get("rule") or {}).get("id") or "")
        if rule == "5715":
            successes += 1
        else:
            failures += 1
            name, _ = account_and_port(row.get("data") or {}, row.get("full_log"), src_ip)
            if name and name != "-":
                accounts.add(str(name))
    agent_id = str(alert["_source"]["agent"]["id"])
    known, automation = source_context(registry, agent_id, src_ip, start)
    return {
        "prior_failures_24h": failures,
        "prior_successes_24h": successes,
        "prior_distinct_accounts_24h": len(accounts),
        "prior_bruteforce_alerts_7d": len(older_alerts),
        "source_context_known": known,
        "known_automation_source": automation,
    }


def execute(client, args):
    alerts = find_alerts(client, args.days, args.settle_seconds, args.alert_limit)
    print(f"Найдено предупреждений 5712/5763: {len(alerts)}")
    registry = load_source_registry(Path(args.source_registry))
    created = existing = skipped = 0
    for alert in alerts:
        events, start, end = find_events(client, alert, args.event_limit)
        if not events:
            skipped += 1
            rule_id = str((alert["_source"].get("rule") or {}).get("id") or "")
            print(f"Пропуск {alert['_id']}: нет связанных событий {ALERT_TO_SOURCE[rule_id]}")
            continue
        historic = history_features(client, alert, start, args.history_limit, registry)
        feature_id, doc = make_document(alert, events, start, end, historic)
        print(json.dumps({
            "wazuh_doc_id": doc["wazuh_doc_id"],
            "feature_doc_id": feature_id,
            "agent": doc["agent_name"], "source_ip": doc["source_ip"],
            "rule_id": doc["rule_id"], "source_rule_id": ALERT_TO_SOURCE[doc["rule_id"]],
            "rule_frequency": doc["rule_frequency"], "features": doc["features"],
        }, ensure_ascii=False))
        if args.write:
            try:
                client.index(index=FEATURE_INDEX, id=feature_id, body=doc,
                             op_type="create", refresh="wait_for")
                created += 1
            except ConflictError:
                existing += 1
    print(f"Результат: создано={created}, уже существовало={existing}, пропущено={skipped}")
    if not args.write:
        print("Режим предварительного просмотра: индекс не изменён")


def main():
    parser = argparse.ArgumentParser(description="Признаки SSH-предупреждений Wazuh 5712/5763")
    parser.add_argument("--days", type=int, default=7, help="Глубина поиска предупреждений в днях")
    parser.add_argument("--settle-seconds", type=int, default=180, help="Задержка до обработки предупреждения")
    parser.add_argument("--alert-limit", type=int, default=200, help="Ограничение числа предупреждений")
    parser.add_argument("--event-limit", type=int, default=2000, help="Ограничение числа событий для предупреждения")
    parser.add_argument("--history-limit", type=int, default=30000,
                        help="Максимум исторических событий на запрос")
    parser.add_argument("--source-registry", default="/etc/soc-ml/ssh-source-registry.json",
                        help="Реестр подтверждённых источников (при отсутствии контекст неизвестен)")
    parser.add_argument("--write", action="store_true", help="Создать документы в индексе признаков")
    args = parser.parse_args()
    if args.days < 1 or args.settle_seconds < 0 or args.alert_limit < 1 or args.event_limit < 1 or args.history_limit < 1:
        parser.error("Числовые аргументы должны быть положительными")
    execute(get_client(), args)


if __name__ == "__main__":
    main()
