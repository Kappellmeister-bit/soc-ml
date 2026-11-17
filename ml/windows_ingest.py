#!/usr/bin/env python3
"""Агрегация Windows-событий 4625 в пятиминутные векторы признаков.

Обрабатываются завершённые интервалы. Положение обработки сохраняется
в Wazuh Indexer без дополнительной базы данных.
"""

import argparse
import hashlib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from getpass import getpass
from ipaddress import ip_address

from opensearchpy import ConflictError, NotFoundError, OpenSearch, helpers

WINDOW = timedelta(minutes=5)
LATENESS = timedelta(minutes=2)
SOURCE_INDEX = "wazuh-alerts-*"
FEATURE_INDEX = "soc-ml-features-v1"
STATE_INDEX = "soc-ml-state-v1"
STATE_ID = "windows-4625-v1"


def parse_utc(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Во времени обязательно указать часовой пояс, например 2026-11-10T18:00:00Z")
    return dt.astimezone(timezone.utc)


def stamp(dt):
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def floor_window(dt):
    return dt.replace(minute=dt.minute // 5 * 5, second=0, microsecond=0)


def loopback_flag(addr):
    try:
        parsed = ip_address(addr)
        return int(parsed.is_loopback or bool(parsed.ipv4_mapped and parsed.ipv4_mapped.is_loopback)
                   if parsed.version == 6 else parsed.is_loopback)
    except ValueError:
        return 0


def max_burst(times):
    left = best = 0
    for right, current in enumerate(times):
        while (current - times[left]).total_seconds() >= 10:
            left += 1
        best = max(best, right - left + 1)
    return best


def get_client():
    client = OpenSearch(
        hosts=[{"host": "127.0.0.1", "port": 9200}],
        http_auth=("admin", getpass("Пароль администратора Wazuh Indexer: ")),
        use_ssl=True, verify_certs=True,
        ca_certs="/etc/wazuh-indexer/certs/root-ca.pem",
        ssl_assert_hostname=False, timeout=30,
    )
    if not client.ping():
        raise RuntimeError("Нет соединения с Wazuh Indexer")
    return client


def ensure_indices(client):
    if not client.indices.exists(index=FEATURE_INDEX):
        client.indices.create(index=FEATURE_INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {
                "window_start": {"type": "date"},
                "generated_at": {"type": "date"},
                "agent_id": {"type": "keyword"},
                "source_ip": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "feature_version": {"type": "keyword"},
                "features": {"properties": {
                    "failed_attempts": {"type": "integer"},
                    "unique_accounts": {"type": "integer"},
                    "avg_attempts_per_minute": {"type": "float"},
                    "max_attempts_10s": {"type": "integer"},
                    "time_span_seconds": {"type": "float"},
                    "is_loopback": {"type": "byte"},
                    "source_ip_missing": {"type": "byte"},
                    "interactive_logons": {"type": "integer"},
                }},
            }}
        })
    if not client.indices.exists(index=STATE_INDEX):
        client.indices.create(index=STATE_INDEX, body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {
                "next_window": {"type": "date"},
                "updated_at": {"type": "date"}
            }}
        })


def load_checkpoint(client):
    if not client.indices.exists(index=STATE_INDEX):
        return None
    try:
        return parse_utc(client.get(index=STATE_INDEX, id=STATE_ID)["_source"]["next_window"])
    except NotFoundError:
        return None


def fetch_events(client, start, end):
    query = {
        "query": {"bool": {"filter": [
            {"term": {"data.win.system.eventID": "4625"}},
            {"range": {"timestamp": {"gte": stamp(start), "lt": stamp(end)}}},
        ]}}
    }
    # Постраничный запрос снимает ограничение на первые 10 000 результатов.
    return helpers.scan(client, index=SOURCE_INDEX, query=query,
                        size=500, scroll="2m", clear_scroll=True,
                        request_timeout=60)


def build_features(hits):
    groups = defaultdict(list)
    seen = set()
    raw_count = 0
    for hit in hits:
        raw_count += 1
        src = hit.get("_source", {})
        system = src.get("data", {}).get("win", {}).get("system", {})
        details = src.get("data", {}).get("win", {}).get("eventdata", {})
        agent = str(src.get("agent", {}).get("id", "unknown"))
        record_id = system.get("eventRecordID")
        if record_id is not None:
            event_key = (agent, str(system.get("computer", "")), str(record_id))
        else:
            event_key = (hit.get("_index"), hit.get("_id"))
        if event_key in seen:
            continue
        seen.add(event_key)
        when = parse_utc(src["timestamp"])
        ip = str(details.get("ipAddress") or "unknown").strip()
        if ip in ("", "-"):
            ip = "unknown"
        key = (agent, ip, floor_window(when))
        groups[key].append((when, str(details.get("targetUserName") or "").strip(),
                            str(details.get("logonType") or "")))

    documents = []
    now = stamp(datetime.now(timezone.utc))
    for (agent, ip, window), rows in sorted(groups.items()):
        rows.sort(key=lambda r: r[0])
        times = [r[0] for r in rows]
        usernames = {r[1] for r in rows if r[1] not in ("", "-")}
        features = {
            "failed_attempts": len(rows),
            "unique_accounts": len(usernames),
            "avg_attempts_per_minute": round(len(rows) / 5, 3),
            "max_attempts_10s": max_burst(times),
            "time_span_seconds": round((times[-1] - times[0]).total_seconds(), 3),
            "is_loopback": loopback_flag(ip),
            "source_ip_missing": int(ip == "unknown"),
            "interactive_logons": sum(row[2] == "2" for row in rows),
        }
        stable_id = hashlib.sha256(
            f"v1|{agent}|{ip}|{stamp(window)}".encode("utf-8")
        ).hexdigest()
        documents.append((stable_id, {
            "window_start": stamp(window),
            "generated_at": now,
            "agent_id": agent,
            "source_ip": ip,
            "event_type": "windows_failed_logon",
            "feature_version": "v1",
            "features": features,
        }))
    return raw_count, len(seen), documents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", help="Начало периода в UTC, например 2026-11-10T18:00:00Z")
    parser.add_argument("--dry-run", action="store_true", help="Просмотр без записи в Indexer")
    args = parser.parse_args()

    client = get_client()
    existing = load_checkpoint(client)
    if existing and not args.dry_run and args.since:
        parser.error("Checkpoint exists; omit --since to resume")
    if args.dry_run and args.since:
        start = floor_window(parse_utc(args.since))
    else:
        start = existing or (floor_window(parse_utc(args.since)) if args.since else None)
    if start is None:
        parser.error("On first run, specify --since, e.g. --since 2026-11-10T18:00:00Z")

    end = floor_window(datetime.now(timezone.utc) - LATENESS)
    if start >= end:
        print("Нет завершённых временных окон для обработки.")
        return
    if not args.dry_run:
        ensure_indices(client)

    print(f"Обработка [{stamp(start)}, {stamp(end)}) | dry-run={args.dry_run}")
    total_raw = total_unique = total_created = total_existing = 0
    current = start
    while current < end:
        boundary = min(current + timedelta(hours=1), end)
        raw, unique, documents = build_features(fetch_events(client, current, boundary))
        created = existing_count = 0
        for doc_id, doc in documents:
            if args.dry_run:
                print(f"  {doc['window_start']} agent={doc['agent_id']} src={doc['source_ip']} "
                      f"features={doc['features']}")
                continue
            try:
                client.index(index=FEATURE_INDEX, id=doc_id, body=doc, op_type="create")
                created += 1
            except ConflictError:
                existing_count += 1
        if not args.dry_run:
            # Контрольная точка обновляется после сохранения всех документов окна.
            client.index(index=STATE_INDEX, id=STATE_ID, body={
                "next_window": stamp(boundary),
                "updated_at": stamp(datetime.now(timezone.utc)),
            }, refresh="wait_for")
        total_raw += raw
        total_unique += unique
        total_created += created
        total_existing += existing_count
        if raw:
            print(f"  {stamp(current)}..{stamp(boundary)}: "
                  f"raw={raw}, уникальных={unique}, feature_windows={len(documents)}, "
                  f"created={created}, already_present={existing_count}")
        current = boundary
    print(f"Готово. Исходных={total_raw}, уникальных={total_unique}, "
          f"created={total_created}, already_present={total_existing}.")
    if not args.dry_run:
        print(f"Сохранено в {FEATURE_INDEX}; контрольная точка в {STATE_INDEX}.")


if __name__ == "__main__":
    main()
