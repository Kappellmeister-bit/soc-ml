#!/usr/bin/env python3
"""Local, conservative SSH v3 feedback -> candidate orchestrator.

No Indexer access. No model activation. No service installation.
By default inspect only; --execute explicitly creates one candidate via ssh_model.update.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import ssh_model


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def jload(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def candidate_records(store):
    folder = store / "versions"
    if not folder.exists():
        return []
    # A prior interrupted save can leave joblib without JSON. Refuse silent retry.
    metadata_versions = {p.stem for p in folder.glob("v[0-9][0-9][0-9][0-9].json")}
    binary_versions = {p.stem for p in folder.glob("v[0-9][0-9][0-9][0-9].joblib")}
    require(not (binary_versions - metadata_versions),
            "Найдены незавершённые версии модели (joblib без метаданных); нужна ручная проверка")
    result = []
    for path in sorted(folder.glob("v[0-9][0-9][0-9][0-9].json")):
        data = jload(path)
        require(data.get("version") == path.stem, f"Неконсистентная версия: {path}")
        result.append(data)
    return result


def preflight(store: Path, feedback: Path):
    """Evaluate current state; read only. Return a status dict."""
    state = ssh_model.active_state(store)
    active = state.get("active_version")
    if not active:
        return {"status": "no_active_model", "message": "Нет активной одобренной модели"}
    active_meta_path = ssh_model.meta_path(store, active)
    require(active_meta_path.is_file(), "Метаданные активной модели отсутствуют")
    active_meta = jload(active_meta_path)
    require(active_meta.get("version") == active and active_meta.get("approved") is True,
            "Активная модель не одобрена или несовместима")
    require(active_meta.get("feature_version") == "v3", "Неверная версия SSH-признаков")
    validation_path = Path(active_meta["validation_file"])
    require(validation_path.is_file() and
            ssh_model.file_digest(validation_path) == active_meta["validation_sha256"],
            "Контрольный набор изменён или отсутствует")
    if not feedback.is_file():
        return {"status": "no_feedback", "active": active, "message": "feedback.csv ещё не создан"}
    manifest_path = feedback.with_name(feedback.stem + ".manifest.json")
    require(manifest_path.is_file(), "Нет манифеста feedback.csv")
    manifest = jload(manifest_path)
    checksum = ssh_model.file_digest(feedback)
    require(manifest.get("feedback_sha256") == checksum, "Контрольная сумма feedback не совпадает")
    require(manifest.get("model_version") == active, "Экспорт выполнен для другой активной модели")
    require(manifest.get("validation_sha256") == active_meta["validation_sha256"],
            "Манифест связан с другой контрольной выборкой")
    require(manifest.get("feature_version") == "v3", "Неверная версия признаков в манифесте")
    ids, yf, Xf, groups = ssh_model.read_csv(feedback)
    require(manifest.get("rows") == len(ids), "Количество меток не совпадает с CSV")
    evidence = manifest.get("labels")
    require(isinstance(evidence, list) and len(evidence) == len(ids),
            "Некорректный перечень подтверждённых меток")
    provenance = {str(r.get("feature_doc_id")): r for r in evidence if isinstance(r, dict)}
    require(len(provenance) == len(ids) and set(provenance) == set(ids),
            "Манифест содержит пропущенные или повторные идентификаторы")
    import csv
    with feedback.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        src = row["label_source"]
        require(src in ("observed_attack", "observed_benign"),
                f"Запрещённый источник обучения: {src}")
        p = provenance[row["feature_doc_id"]]
        verdict = "tp" if row["label"] == "1" else "fp"
        require(p.get("verdict") == verdict and bool(p.get("label_event_id")),
                "Метка в CSV не совпадает с подтверждением")
        require((src == "observed_attack") == (verdict == "tp"),
                "Некорректное соответствие класса происхождению")

    validation_ids, _, _, validation_groups = ssh_model.read_csv(validation_path)
    require(not (set(ids) & set(validation_ids)) and not (groups & validation_groups),
            "Обнаружено пересечение с контрольной выборкой")
    require(not (set(ssh_model.id_digest(x) for x in ids) &
                 set(active_meta.get("trained_id_hashes", []))) and
            not (groups & set(active_meta.get("trained_groups", []))),
            "Обнаружено повторное использование обучающих примеров или групп")

    existing = candidate_records(store)
    exact = [m for m in existing if m.get("kind") == "incremental" and
             m.get("feedback_sha256") == checksum and m.get("previous_version") == active]
    if exact:
        require(len(exact) == 1, "Существуют дублирующие версии-кандидаты")
        return {"status": "already_created", "active": active,
                "candidate": exact[0]["version"], "rows": len(ids),
                "message": "Кандидат уже существует; повторное обучение запрещено"}
    pending = [m for m in existing if m.get("kind") == "incremental" and
               m.get("previous_version") == active]
    if pending:
        return {"status": "pending_candidate", "active": active,
                "candidate": pending[-1]["version"], "rows": len(ids),
                "message": "Есть кандидат от активной версии; требуется ручное решение"}
    return {"status": "ready", "active": active, "rows": len(ids),
            "sha256": checksum, "message": "Можно создать одного кандидата; активация не выполняется"}


@contextmanager
def exclusive_lock(store):
    require(store.is_dir(), "Каталог реестра моделей отсутствует")
    lock_path = store / ".ssh-feedback-candidate.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Другой экземпляр обработки обратной связи уже работает") from exc
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def execute(store, feedback):
    """One candidate at most; rely on candidate metadata as crash-safe receipt."""
    # No state changes (including lock-file creation) in no-op paths.
    initial = preflight(store, feedback)
    if initial["status"] != "ready":
        return initial
    with exclusive_lock(store):
        before = preflight(store, feedback)
        if before["status"] != "ready":
            return before
        sha = before["sha256"]
        ssh_model.update(SimpleNamespace(store=str(store), feedback_file=str(feedback)))
        after = [m for m in candidate_records(store)
                 if m.get("kind") == "incremental" and
                 m.get("previous_version") == before["active"] and
                 m.get("feedback_sha256") == sha]
        require(len(after) == 1, "Обновление завершилось без однозначно созданного кандидата")
        return {"status": "created", "active": before["active"],
                "candidate": after[0]["version"], "approved": after[0]["approved"],
                "rows": before["rows"],
                "message": "Кандидат записан; действующая версия не переключалась"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", default=ssh_model.DEFAULT_STORE)
    parser.add_argument("--feedback", default="/var/lib/soc-ml/datasets-v3/feedback.csv")
    parser.add_argument("--execute", action="store_true", help="Создать кандидата; требуется явное разрешение")
    args = parser.parse_args()
    try:
        store, feedback = Path(args.store), Path(args.feedback)
        result = execute(store, feedback) if args.execute else preflight(store, feedback)
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, RuntimeError) as exc:
        parser.exit(2, f"ОТКАЗ: {exc}\n")


if __name__ == "__main__":
    main()
