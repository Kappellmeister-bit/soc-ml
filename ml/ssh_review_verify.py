#!/usr/bin/env python3
# Подтверждение решений аналитика

from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
from types import SimpleNamespace

import ssh_labels

REVIEW_INDEX = "soc-ml-reviews-v1"
LABEL_INDEX = ssh_labels.LABEL_INDEX
REVIEW_FIELD = "review_event_id"


def latest_review(client, alert_id: str):
    result = client.search(index=REVIEW_INDEX, body={
        "size": 1,
        "query": {"term": {"wazuh_doc_id": alert_id}},
        "sort": [
            {"created_at": {"order": "desc"}},
            {"review_event_id": {"order": "desc"}},
        ],
    })
    hits = (result.get("hits") or {}).get("hits") or []
    if not hits:
        raise ValueError("Для предупреждения нет решений аналитика")
    hit = hits[0]
    row = hit.get("_source") or {}
    if (not row.get(REVIEW_FIELD) or row[REVIEW_FIELD] != hit.get("_id")
            or row.get("wazuh_doc_id") != alert_id):
        raise ValueError("Повреждена связь ID review с документом Indexer")
    return row


def require_mapping(client):
    if not client.indices.exists(index=LABEL_INDEX):
        raise ValueError(f"Отсутствует индекс {LABEL_INDEX}; сначала выполните ssh_labels.py init")
    mapping = client.indices.get_mapping(index=LABEL_INDEX)[LABEL_INDEX]["mappings"]
    if mapping.get("dynamic") != "strict":
        raise ValueError("Индекс подтверждений должен иметь dynamic=strict")
    field = (mapping.get("properties") or {}).get(REVIEW_FIELD)
    if field != {"type": "keyword"}:
        raise ValueError("Нет поля review_event_id: выполните prepare-mapping --write")


def prepare_mapping(client, write: bool):
    if not client.indices.exists(index=LABEL_INDEX):
        raise ValueError(f"Отсутствует {LABEL_INDEX}: сначала ssh_labels.py init")
    mapping = client.indices.get_mapping(index=LABEL_INDEX)[LABEL_INDEX]["mappings"]
    if mapping.get("dynamic") != "strict":
        raise ValueError("Схема существующего индекса нестрогая: отказ")
    field = (mapping.get("properties") or {}).get(REVIEW_FIELD)
    if field:
        if field != {"type": "keyword"}:
            raise ValueError("Поле review_event_id имеет несовместимую схему")
        print("Схема уже подготовлена; ничего менять не требуется")
        return False
    if not write:
        print("Предпросмотр: требуется добавить keyword review_event_id; изменений нет")
        return False
    client.indices.put_mapping(index=LABEL_INDEX, body={
        "properties": {REVIEW_FIELD: {"type": "keyword"}}
    })
    require_mapping(client)
    print("Добавлено поле review_event_id в существующий индекс (без удаления документов)")
    return True


def build_label(client, *, alert_id: str, review_id: str, verdict: str,
                source_type: str, evidence: str, verified_by: str,
                allow_training: bool):
    review = latest_review(client, alert_id)
    if review[REVIEW_FIELD] != review_id:
        raise ValueError("Review уже не последний; откройте актуальную историю")
    if review.get("origin") != "portal" or review.get("training_status") != "unverified":
        raise ValueError("Источник или статус review не соответствует ожидаемому")
    if verdict != review.get("verdict") or verdict not in ("tp", "fp"):
        raise ValueError("Метка не совпадает с последним однозначным TP/FP review")
    if source_type not in ssh_labels.ORIGINS or ssh_labels.ORIGINS[source_type] != verdict:
        raise ValueError("Происхождение не соответствует TP/FP")
    if allow_training and not source_type.startswith(("observed_", "synthetic_")):
        raise ValueError("Контролируемые сценарии нельзя включать в рабочее обучение")
    normalized_evidence = " ".join(evidence.split())
    if not 20 <= len(normalized_evidence) <= 1000:
        raise ValueError("Требуется обоснование длиной 20–1000 символов")
    if not verified_by or not verified_by.strip() or len(verified_by.strip()) > 120:
        raise ValueError("Необходимо указать проверяющего")
    feature = ssh_labels.single_feature(client, alert_id)
    alert = ssh_labels.single_alert(client, alert_id)
    ssh_labels.verify_link(feature, alert)
    if review.get("wazuh_index") != alert["_index"]:
        raise ValueError("Wazuh _index не совпадает с исходным review")
    if str((alert["_source"].get("rule") or {}).get("id")) not in ssh_labels.RULES:
        raise ValueError("Неподдерживаемое правило")
    f, a = feature["_source"], alert["_source"]
    is_synthetic = (alert_id.startswith("socml-syn-") and
                    (a.get("agent") or {}).get("name") == "synthetic-ssh-lab" and
                    str((a.get("rule") or {}).get("description") or "").startswith("[SYNTHETIC SOC-ML "))
    if source_type.startswith("synthetic_") != is_synthetic:
        raise ValueError("Происхождение метки не соответствует синтетическому документу")
    label_id = "rv-" + hashlib.sha256(
        (review_id + "\0" + alert_id).encode("utf-8")
    ).hexdigest()[:40]
    record = {
        "label_event_id": label_id,
        "review_event_id": review_id,
        "wazuh_doc_id": alert_id,
        "wazuh_index": alert["_index"],
        "wazuh_alert_id": str(a.get("id") or ""),
        "feature_doc_id": feature["_id"],
        "rule_id": str(f["rule_id"]),
        "agent_id": str(f["agent_id"]),
        "source_ip": str(f["source_ip"]),
        "verdict": verdict,
        "source_type": source_type,
        "evidence": normalized_evidence,
        "verified_by": verified_by.strip(),
        "training_status": "verified",
        "training_eligible": bool(allow_training),
        "evaluation_eligible": False,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
    }
    return label_id, record


def verify(client, args):
    label_id, record = build_label(
        client, alert_id=args.alert_id, review_id=args.review_id,
        verdict=args.verdict, source_type=args.source_type,
        evidence=args.evidence, verified_by=args.verified_by,
        allow_training=args.allow_training,
    )
    print(f"Review: {record['review_event_id']} / Wazuh: {record['wazuh_doc_id']}")
    print(f"Метка: {record['verdict']} / источник: {record['source_type']}")
    print(f"Для обучения: {record['training_eligible']}")
    if not args.write:
        print("Предпросмотр: ничего не сохранено")
        return False
    require_mapping(client)
    # Повторная проверка решения
    if latest_review(client, args.alert_id)[REVIEW_FIELD] != args.review_id:
        raise ValueError("Появилось новое review; запись отменена")
    if client.exists(index=LABEL_INDEX, id=label_id):
        # Проверка существующей метки
        saved = client.get(index=LABEL_INDEX, id=label_id)["_source"]
        compare = ("review_event_id", "wazuh_doc_id", "wazuh_index", "verdict",
                   "source_type", "evidence", "verified_by", "training_eligible")
        if any(saved.get(name) != record.get(name) for name in compare):
            raise ValueError("Метка по review уже существует с другими параметрами")
        print("Подтверждение уже существует: повторного документа нет")
        return False
    # Защита от дублей
    client.index(index=LABEL_INDEX, id=label_id, body=record,
                 op_type="create", refresh="wait_for")
    print(f"Метка сохранена: {label_id}")
    return True


def parse_args():
    parser = argparse.ArgumentParser(description="Подтверждение решений аналитика")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9200)
    parser.add_argument("--user", default="admin")
    parser.add_argument("--ca", default="/etc/wazuh-indexer/certs/root-ca.pem")
    command = parser.add_subparsers(dest="action", required=True)
    prepare = command.add_parser("prepare-mapping", help="Добавить review_event_id в индекс labels")
    prepare.add_argument("--write", action="store_true")
    check = command.add_parser("verify", help="Проверить последнее решение и сформировать метку")
    check.add_argument("--alert-id", required=True, help="OpenSearch _id предупреждения Wazuh")
    check.add_argument("--review-id", required=True, help="review_event_id последнего решения")
    check.add_argument("--verdict", choices=("tp", "fp"), required=True)
    check.add_argument("--source-type", choices=tuple(ssh_labels.ORIGINS), required=True)
    check.add_argument("--evidence", required=True)
    check.add_argument("--verified-by", required=True)
    check.add_argument("--allow-training", action="store_true")
    check.add_argument("--write", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    # Запрос пароля
    client = ssh_labels.connect(args)
    try:
        if args.action == "prepare-mapping":
            prepare_mapping(client, args.write)
        else:
            verify(client, args)
    finally:
        client.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError) as exc:
        raise SystemExit(f"Ошибка: {exc}") from exc
