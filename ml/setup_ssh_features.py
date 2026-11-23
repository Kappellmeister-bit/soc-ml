#!/usr/bin/env python3
"""Создание индекса признаков SSH и ограниченной роли Wazuh Indexer."""

from getpass import getpass
import os

from opensearchpy import OpenSearch

INDEX = "soc-ml-features-v3"
ROLE = "socml-ssh-features-v3-role"
WORKER = "socml-worker"

MAPPING = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {
        "dynamic": "strict",
        "properties": {
            "timestamp": {"type": "date"},
            "created_at": {"type": "date"},
            "window_start": {"type": "date"},
            "window_end": {"type": "date"},
            "feature_version": {"type": "keyword"},
            "event_type": {"type": "keyword"},
            "wazuh_index": {"type": "keyword"},
            "wazuh_doc_id": {"type": "keyword"},
            "wazuh_alert_id": {"type": "keyword"},
            "rule_id": {"type": "keyword"},
            "rule_frequency": {"type": "integer"},
            "agent_id": {"type": "keyword"},
            "agent_name": {"type": "keyword"},
            "source_ip": {"type": "ip", "ignore_malformed": True},
            "window_seconds": {"type": "integer"},
            "source_event_count": {"type": "integer"},
            "source_events": {"type": "nested", "properties": {
                "wazuh_doc_id": {"type": "keyword"},
                "wazuh_index": {"type": "keyword"},
                "timestamp": {"type": "date"},
            }},
            "features": {"type": "object", "dynamic": "strict", "properties": {
                "failure_events": {"type": "integer"},
                "unique_accounts": {"type": "integer"},
                "distinct_source_ports": {"type": "integer"},
                "events_per_minute": {"type": "float"},
                "max_events_10s": {"type": "integer"},
                "event_span_seconds": {"type": "float"},
                "missing_port_events": {"type": "integer"},
                "prior_failures_24h": {"type": "integer"},
                "prior_successes_24h": {"type": "integer"},
                "prior_distinct_accounts_24h": {"type": "integer"},
                "prior_bruteforce_alerts_7d": {"type": "integer"},
                "source_context_known": {"type": "integer"},
                "known_automation_source": {"type": "integer"},
                "is_password_failure_alert": {"type": "integer"},
            }},
        },
    },
}


def main():
    if os.geteuid() != 0:
        raise SystemExit("Скрипт запускается от root на soc-ml-01")
    username = input("Имя администратора Indexer [admin]: ").strip() or "admin"
    password = getpass("Пароль администратора Indexer: ")
    client = OpenSearch(
        hosts=[{"host": "127.0.0.1", "port": 9200}],
        http_auth=(username, password), use_ssl=True, verify_certs=True,
        ca_certs="/etc/soc-ml/root-ca.pem", ssl_assert_hostname=False,
        timeout=30,
    )
    if not client.ping():
        raise RuntimeError("Администратор не может подключиться к Indexer")
    if not client.indices.exists(index=INDEX):
        client.indices.create(index=INDEX, body=MAPPING)
        print(f"Создан индекс {INDEX}")
    else:
        mapping = client.indices.get_mapping(index=INDEX)[INDEX]["mappings"]
        actual = mapping.get("properties", {})
        expected = MAPPING["mappings"]["properties"]
        if mapping.get("dynamic") != "strict" or any(key not in actual for key in expected):
            raise RuntimeError(f"Существующий {INDEX} несовместим с ожидаемой схемой")
        print(f"Индекс {INDEX} уже существует")
    # Отдельная роль не меняет существующие права на исходные предупреждения.
    role = {
        "description": "Извлечение признаков SSH-аутентификации",
        "cluster_permissions": ["indices:data/read/scroll", "indices:data/read/scroll/clear"],
        "index_permissions": [
            {"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read", "indices:data/read/scroll", "indices:data/read/scroll/clear"]},
            {"index_patterns": [INDEX], "allowed_actions": ["read", "index"]},
        ],
        "tenant_permissions": [],
    }
    client.transport.perform_request("PUT", f"/_plugins/_security/api/roles/{ROLE}", body=role)
    client.transport.perform_request("PUT", f"/_plugins/_security/api/rolesmapping/{ROLE}", body={
        "users": [WORKER], "backend_roles": [], "hosts": [],
    })
    print(f"Роль {ROLE} назначена пользователю {WORKER}")
    # Существующие права на прогнозы v1 не меняем.
    inference_role = "socml-ssh-inference-v3-reader"
    client.transport.perform_request("PUT", f"/_plugins/_security/api/roles/{inference_role}", body={
        "description": "Чтение признаков SSH v3 для прогнозирования",
        "cluster_permissions": ["indices:data/read/scroll", "indices:data/read/scroll/clear"],
        "index_permissions": [{"index_patterns": [INDEX],
                               "allowed_actions": ["read", "indices:data/read/scroll",
                                                   "indices:data/read/scroll/clear"]}],
        "tenant_permissions": [],
    })
    client.transport.perform_request("PUT", f"/_plugins/_security/api/rolesmapping/{inference_role}", body={
        "users": [WORKER], "backend_roles": [], "hosts": [],
    })
    print(f"Роль {inference_role} назначена пользователю {WORKER}")


if __name__ == "__main__":
    main()
