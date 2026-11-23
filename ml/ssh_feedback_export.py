#!/usr/bin/env python3
"""Безопасная подготовка feedback.csv из подтверждённых SSH v3 меток.

Запись только в локальные CSV/JSON. Не создаёт/не меняет документы в Indexer,
не обучает модель, не переключает версии и не трогает systemd.
Совместим с build_ssh_dataset.py и ssh_model.py от 23.11.2026.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import build_ssh_dataset as dataset
import ssh_model

assert tuple(dataset.COLUMNS) == tuple(ssh_model.CSV_COLUMNS), "Несовместимые CSV схемы"
REVIEW_INDEX = "soc-ml-reviews-v1"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def active_metadata(store: Path):
    """Читаем только JSON; joblib не загружается."""
    state_path = store / "active.json"
    if not state_path.exists():
        return None
    state = json.loads(state_path.read_text(encoding="utf-8"))
    version = state.get("active_version")
    if not version:
        return None
    require(isinstance(version, str) and version.startswith("v")
            and len(version) == 5 and version[1:].isdigit(),
            "Некорректная активная версия")
    meta = json.loads((store / "versions" / f"{version}.json").read_text(encoding="utf-8"))
    require(meta.get("version") == version and meta.get("approved") is True
            and meta.get("feature_version") == "v3", "Активная версия не одобрена/несовместима")
    validation = Path(meta["validation_file"])
    require(validation.is_file(), "Отсутствует неизменная validation.csv")
    require(ssh_model.file_digest(validation) == meta["validation_sha256"],
            "Контрольная выборка изменилась: экспорт запрещён")
    val_ids, _, _, val_groups = ssh_model.read_csv(validation)
    return {
        "version": version,
        "trained_hashes": set(meta.get("trained_id_hashes", [])),
        "trained_groups": set(meta.get("trained_groups", [])),
        "validation_ids": set(val_ids),
        "validation_groups": val_groups,
        "validation_sha256": meta["validation_sha256"],
    }


def latest_reviews(hits):
    current = {}
    for hit in hits:
        src = hit.get("_source") or {}
        alert_id = str(src.get("wazuh_doc_id") or "")
        if not alert_id:
            continue
        review_id = str(src.get("review_event_id") or "")
        if not review_id or review_id != hit.get("_id"):
            raise ValueError(f"Несовместимый идентификатор review для {alert_id}")
        order = (str(src.get("created_at") or ""), review_id)
        if alert_id not in current or order > current[alert_id][0]:
            current[alert_id] = (order, src)
    return {key: value[1] for key, value in current.items()}


def select_rows(features, labels, reviews, active):
    """Не изменяет аргументы. При сомнительной разметке исключает запись."""
    validated_rows, source_counts = dataset.build_rows(features, labels)
    latest_label = dataset.last_labels(labels)
    latest_review = latest_reviews(reviews)
    counts = Counter(source_counts)
    included = []
    label_provenance = []
    id_to_alert = {hit.get("_id"): str((hit.get("_source") or {}).get("wazuh_doc_id") or "")
                   for hit in features}
    for row in sorted(validated_rows, key=lambda r: r["feature_doc_id"]):
        feature_id = row["feature_doc_id"]
        alert_id = id_to_alert.get(feature_id)
        require(alert_id, f"Не найден wazuh_doc_id для feature {feature_id}")
        label = latest_label[alert_id]
        if label.get("feature_doc_id") != feature_id:
            counts["feature_id_mismatch"] += 1
            continue
        if not str(label.get("label_event_id") or ""):
            counts["missing_label_event_id"] += 1
            continue
        review_id = str(label.get("review_event_id") or "")
        review = latest_review.get(alert_id)
        if review_id:
            if not review or review_id != review.get("review_event_id"):
                counts["review_superseded_or_missing"] += 1
                continue
            if review.get("verdict") != label.get("verdict"):
                counts["review_verdict_conflict"] += 1
                continue
        elif review:
            # Если существует новое решение в портале, метку из CLI без review-id
            # нельзя объявить актуальной: требуется повторное подтверждение.
            counts["label_not_linked_to_latest_review"] += 1
            continue
        if active:
            feature_hash = ssh_model.id_digest(feature_id)
            group = row["dataset_group"]
            if feature_hash in active["trained_hashes"]:
                counts["already_trained_or_corrected"] += 1
                continue
            if feature_id in active["validation_ids"] or group in active["validation_groups"]:
                counts["validation_overlap"] += 1
                continue
            if group in active["trained_groups"]:
                counts["training_group_overlap"] += 1
                continue
        included.append(row)
        label_provenance.append({
            "feature_doc_id": feature_id,
            "wazuh_doc_id": alert_id,
            "label_event_id": str(label.get("label_event_id") or ""),
            "review_event_id": review_id,
            "verdict": str(label.get("verdict") or ""),
        })
    require(len({r["feature_doc_id"] for r in included}) == len(included),
            "Обнаружены повторные feature ID")
    return included, label_provenance, counts


def csv_bytes(rows):
    data = io.StringIO(newline="")
    writer = csv.DictWriter(data, fieldnames=ssh_model.CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return data.getvalue().encode("utf-8")


def _atomic_create(path: Path, content: bytes):
    """Создаёт файл только при отсутствии; повтор с теми же байтами идемпотентен."""
    if path.exists():
        if path.read_bytes() == content:
            return "unchanged"
        raise FileExistsError(f"{path} уже существует с другим содержимым; не перезаписываю")
    fd, tmp = tempfile.mkstemp(prefix=".socml-feedback-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, 0o600)
        # O_EXCL семантика без перезаписи через hard link: при конкуренции отказываем.
        try:
            os.link(tmp, path)
        except FileExistsError:
            if path.read_bytes() != content:
                raise
            return "unchanged"
        return "created"
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def write_files(rows, provenance, meta, output: Path):
    require(rows, "Новых пригодных меток нет; feedback.csv не создаём")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(output.parent, 0o700)
    payload = csv_bytes(rows)
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "model_version": meta["version"],
        "feature_version": "v3",
        "feedback_sha256": sha256(payload),
        "validation_sha256": meta["validation_sha256"],
        "rows": len(rows),
        "labels": provenance,
        "note": "Экспорт не обучает и не активирует модель. Метки считаются использованными только после создания кандидата.",
    }
    manifest_path = output.with_name(output.stem + ".manifest.json")
    # При повторном запуске существующий CSV должен быть эквивалентен; манифест неизменяем.
    if output.exists():
        require(output.read_bytes() == payload, "feedback.csv уже существует и отличается")
        require(manifest_path.exists(), "feedback.csv существует без манифеста; требуется ручная проверка")
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(saved["feedback_sha256"] == sha256(payload)
                and saved["model_version"] == meta["version"],
                "Существующий манифест не соответствует экспорту")
        require(saved.get("labels") == provenance,
                "Существующий манифест содержит другое подтверждение меток; требуется ручная проверка")
        return "unchanged", saved
    result = _atomic_create(output, payload)
    _atomic_create(manifest_path, (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return result, manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", default=9200, type=int)
    p.add_argument("--user", default="admin")
    p.add_argument("--ca", default="/etc/wazuh-indexer/certs/root-ca.pem")
    p.add_argument("--max-records", type=int, default=100000)
    p.add_argument("--store", default=ssh_model.DEFAULT_STORE)
    p.add_argument("--output", default="/var/lib/soc-ml/datasets-v3/feedback.csv")
    p.add_argument("--write", action="store_true", help="Создать CSV и manifest; без флага — только отчёт")
    args = p.parse_args()
    client = None
    try:
        active = active_metadata(Path(args.store))
        client = dataset.connect(args)  # пароль интерактивно, в файлы не записывается
        feature_hits = dataset.read_index(client, dataset.FEATURE_INDEX, args.max_records)
        label_hits = dataset.read_index(client, dataset.LABEL_INDEX, args.max_records)
        review_hits = dataset.read_index(client, REVIEW_INDEX, args.max_records)
        rows, provenance, counts = select_rows(feature_hits, label_hits, review_hits, active)
        print(f"Активная одобренная модель: {active['version'] if active else 'нет'}")
        print(f"Признаков: {len(feature_hits)}; label-документов: {len(label_hits)}; reviews: {len(review_hits)}")
        print(f"Новых пригодных наблюдений: {len(rows)}")
        for k in ("controlled_excluded", "unverified", "without_label", "not_eligible",
                  "review_superseded_or_missing", "label_not_linked_to_latest_review",
                  "already_trained_or_corrected", "validation_overlap", "training_group_overlap",
                  "feature_id_mismatch", "missing_label_event_id"):
            if counts[k]:
                print(f"  {k}: {counts[k]}")
        if not args.write:
            print("Предпросмотр: файлы и Indexer не менялись")
            return
        require(active is not None, "Для экспорта нужен активный одобренный реестр модели; сейчас нет")
        if not rows:
            print("0 новых пригодных меток; файлов не создаём")
            return
        output = Path(args.output).resolve()
        # Не позволяем случайно затереть контрольную выборку.
        require(output.name not in ("train.csv", "validation.csv"),
                "Путь output совпадает с именем основной выборки")
        # До записи итогового файла запускаем тот же валидатор, что использует ssh_model.update.
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, preflight_name = tempfile.mkstemp(prefix=".socml-preflight-", suffix=".csv", dir=output.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(csv_bytes(rows))
            ids, _, _, groups = ssh_model.read_csv(Path(preflight_name))
            require(len(ids) == len(rows) and not (groups & active["validation_groups"]),
                    "Предварительная валидация CSV не пройдена")
        finally:
            os.unlink(preflight_name)
        status, manifest = write_files(rows, provenance, active, output)
        print(f"CSV: {output}; {len(rows)} строк, sha256={manifest['feedback_sha256']}, {status}")
        print("Никаких изменений модели, Indexer и служб не выполнено")
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        p.exit(2, f"ОТКАЗ: {exc}\n")
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    main()
