#!/usr/bin/env python3
# Обучение и версии моделей

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler

FEATURES = (
    "failure_events", "unique_accounts", "distinct_source_ports",
    "events_per_minute", "max_events_10s", "event_span_seconds",
    "missing_port_events",
    "prior_failures_24h", "prior_successes_24h", "prior_distinct_accounts_24h",
    "prior_bruteforce_alerts_7d", "source_context_known", "known_automation_source",
    "is_password_failure_alert",
)
META = (
    "feature_doc_id", "label", "agent_id", "source_ip",
    "event_type", "feature_version", "label_source", "dataset_group",
)
CSV_COLUMNS = META + FEATURES
EXPECTED_EVENT = "ssh_bruteforce_alert"
FEATURE_VERSION = "v3"
DEFAULT_STORE = "/var/lib/soc-ml/ssh-model-v3"
THRESHOLD = 0.5  # Только для совместимости и базового сравнения
MIN_FP_REMOVAL = 0.20
APPROVAL_POLICY = "recall-100-fp-removal-20-v1"


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest_bytes(data: bytes):
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path):
    return digest_bytes(path.read_bytes())


def id_digest(value: str):
    return digest_bytes(value.encode("utf-8"))


def atomic_json(path: Path, content: dict):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(content, out, indent=2, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def atomic_model(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".joblib")
    os.close(fd)
    try:
        joblib.dump(payload, name)
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_csv(path: Path, *, allow_synthetic=False):
    require(path.is_file(), f"CSV не найден: {path}")
    rows = []
    groups = []
    with path.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        require(reader.fieldnames is not None, f"В CSV отсутствует заголовок: {path}")
        missing = set(CSV_COLUMNS) - set(reader.fieldnames)
        require(not missing, f"В CSV нет столбцов: {sorted(missing)}")
        for line, row in enumerate(reader, 2):
            def check(value):
                require(value, f"Нет значения в строке {line}: {path}")
                return value
            feature_id = check(row["feature_doc_id"])
            label_string = check(row["label"])
            require(label_string in {"0", "1"}, f"Недопустимая метка в строке {line}")
            require(row["event_type"] == EXPECTED_EVENT, f"Неверный тип события в строке {line}")
            require(row["feature_version"] == FEATURE_VERSION, f"Неверная версия признаков в строке {line}")
            source = check(row["label_source"])
            require((allow_synthetic and source == "synthetic_scenario") or
                    (source not in {"generated"} and not source.startswith("synthetic")),
                    f"Недопустимый источник метки в строке {line}")
            vector = []
            for name in FEATURES:
                val = float(check(row[name]))
                require(math.isfinite(val), f"Неконечное значение признака {name} в строке {line}")
                vector.append(val)
            require(all(v >= 0 for v in vector), f"Отрицательное значение признака в строке {line}")
            (n, unique, ports, rate, burst, span, missing_ports,
             previous_failures, previous_successes, previous_accounts, previous_alerts,
             context_known, automation_source, password_alert) = vector
            require(n >= 1 and unique <= n and ports <= n and burst <= n and missing_ports <= n,
                    f"Несогласованные счётчики в строке {line}")
            require(0 <= span <= 120.001, f"Неверная длительность интервала в строке {line}")
            require(abs(rate - n / 2) < 0.011,
                    f"Несогласованная частота событий в строке {line}")
            require(previous_accounts <= previous_failures,
                    f"Число прежних аккаунтов больше числа неудач в строке {line}")
            require(context_known in (0, 1) and automation_source in (0, 1),
                    f"Контекст источника должен быть двоичным в строке {line}")
            require(automation_source <= context_known,
                    f"Недопустимый контекст автоматизации в строке {line}")
            require(password_alert in (0, 1),
                    f"Некорректный тип SSH-предупреждения в строке {line}")
            require(bool(check(row["dataset_group"])), f"Нет группы наблюдений в строке {line}")
            rows.append((feature_id, int(label_string), vector))
            groups.append(row["dataset_group"].strip())
    require(rows, f"CSV пуст: {path}")
    ids = [item[0] for item in rows]
    require(len(set(ids)) == len(ids), f"Повторный feature_doc_id в {path}")
    return ids, np.asarray([item[1] for item in rows], dtype=np.int64), np.asarray(
        [item[2] for item in rows], dtype=np.float64), set(groups)


def require_disjoint(ids_a, ids_b, a, b):
    require(not (set(ids_a) & set(ids_b)), f"Совпадающие ID примеров в {a} and {b}")


def require_two_classes(y, name, min_per_class):
    counts = Counter(y.tolist())
    require(counts[0] >= min_per_class and counts[1] >= min_per_class,
            f"{name} требует не менее {min_per_class} примеров каждого класса; получено {dict(counts)}")


def quality(model, scaler, X, y, threshold=THRESHOLD):
    return quality_scores(scores_for(model, scaler, X), y, threshold)


def scores_for(model, scaler, X):
    # Точность совпадает с форматом прогноза.
    return np.array([round(float(v), 6) for v in model.predict_proba(scaler.transform(X))[:, 1]])


def select_threshold(scores, y):
    require_two_classes(y, "Выбор порога", 1)
    # При равенстве порогу сохраняется класс TP.
    return min(0.999999, max(0.000001, float(np.min(scores[y == 1]))))


def approved_quality(metrics):
    # Сравниваем целые счётчики, а не округлённые метрики.
    return (metrics["tp"] > 0 and metrics["fn"] == 0 and
            metrics["tn"] + metrics["fp"] > 0 and
            5 * metrics["tn"] >= metrics["tn"] + metrics["fp"])


def quality_scores(probabilities, y, threshold):
    predictions = (probabilities >= threshold).astype(np.int64)
    tn, fp, fn, tp = [int(v) for v in confusion_matrix(y, predictions, labels=[0, 1]).ravel()]
    return {
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "threshold": threshold,
        "fp_removed": round(tn / (fp + tn), 4) if fp + tn else None,
    }


def summarize(title, metrics):
    print(f"{title}: TP={metrics['tp']} FN={metrics['fn']} "
          f"FP={metrics['fp']} TN={metrics['tn']} | "
          f"recall={metrics['recall']:.3f} "
          f"FPR={metrics['false_positive_rate']:.3f} "
          f"at threshold={metrics['threshold']}")


def json_read(path: Path):
    require(path.exists(), f"Отсутствует: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def model_path(store: Path, version: str):
    return store / "versions" / f"{version}.joblib"


def meta_path(store: Path, version: str):
    return store / "versions" / f"{version}.json"


def load_version(store: Path, version: str):
    meta = json_read(meta_path(store, version))
    # Только доверенные файлы joblib
    payload = joblib.load(model_path(store, version))
    require(tuple(payload["feature_names"]) == FEATURES, "Несовместимый состав признаков")
    require(meta["feature_version"] == FEATURE_VERSION, "Несовместимая версия схемы")
    return payload, meta


def next_version(store: Path):
    folder = store / "versions"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    present = [int(p.stem[1:]) for p in folder.glob("v[0-9][0-9][0-9][0-9].json")]
    return f"v{max(present, default=0) + 1:04d}"


def save_version(store: Path, version: str, payload: dict, metadata: dict):
    # Сохранение модели и метаданных
    atomic_model(model_path(store, version), payload)
    atomic_json(meta_path(store, version), metadata)


def active_state(store: Path):
    file = store / "active.json"
    if not file.exists():
        return {"active_version": None, "history": []}
    return json_read(file)


def write_active(store: Path, version: str, history: list):
    atomic_json(store / "active.json", {
        "active_version": version,
        "history": history,
        "updated_at": now_utc(),
    })


def make_weights(y):
    # Фиксированные веса классов
    counts = Counter(y.tolist())
    n = len(y)
    return {str(label): float(min(10.0, n / (2 * counts[label]))) for label in (0, 1)}


def weights_for(y, weight_map):
    return np.asarray([weight_map[str(int(v))] for v in y], dtype=float)


def fit_initial(Xt, yt):
    scaler = StandardScaler().fit(Xt)
    transformed = scaler.transform(Xt)
    model = SGDClassifier(loss="log_loss", penalty="l2", alpha=0.0001,
                          learning_rate="constant", eta0=0.005,
                          random_state=42, average=False)
    weight_map = make_weights(yt)
    rng = np.random.default_rng(42)
    for epoch in range(12):
        permutation = rng.permutation(len(yt))
        model.partial_fit(transformed[permutation], yt[permutation],
                          classes=np.array([0, 1], dtype=np.int64),
                          sample_weight=weights_for(yt[permutation], weight_map))
    return model, scaler, weight_map


def train(args):
    store = Path(args.store)
    require(not list((store / "versions").glob("v*.json")) if (store / "versions").exists() else True,
            "Реестр уже содержит версии; используйте update.")
    train_path = Path(args.train_file).resolve()
    val_path = Path(args.validation_file).resolve()
    require(train_path != val_path, "Обучающая и контрольная выборки должны быть разными файлами")
    allow_synthetic = getattr(args, "allow_synthetic", False)
    train_ids, yt, Xt, train_groups = read_csv(train_path, allow_synthetic=allow_synthetic)
    val_ids, yv, Xv, val_groups = read_csv(val_path, allow_synthetic=allow_synthetic)
    require_disjoint(train_ids, val_ids, "train", "контрольная")
    require(not (train_groups & val_groups), "Группы наблюдений пересекаются между обучением и проверкой")
    require_two_classes(yt, "Начальное обучение", 10)
    require_two_classes(yv, "Проверка", 5)
    model, scaler, weight_map = fit_initial(Xt, yt)
    scores = scores_for(model, scaler, Xv)
    threshold = select_threshold(scores, yv)
    result = quality_scores(scores, yv, threshold)
    approved = approved_quality(result)
    version = next_version(store)
    payload = {"model": model, "scaler": scaler,
               "feature_names": list(FEATURES), "threshold": threshold}
    metadata = {
        "version": version, "previous_version": None, "created_at": now_utc(),
        "kind": "initial", "approved": approved,
        "approval_policy": APPROVAL_POLICY, "threshold": threshold,
        "allow_synthetic": allow_synthetic,
        "reason": "начальная проверка пройдена" if approved else "начальная проверка не пройдена",
        "feature_version": FEATURE_VERSION, "sklearn_version": sklearn_version,
        "validation_file": str(val_path), "validation_sha256": file_digest(val_path),
        "training_sha256": file_digest(train_path), "training_examples": len(yt),
        "trained_id_hashes": sorted(id_digest(v) for v in train_ids),
        "trained_groups": sorted(train_groups),
        "weights": weight_map, "metrics": result,
    }
    save_version(store, version, payload, metadata)
    summarize(f"Начальная версия {version}", result)
    print(f"Кандидат {version}: {'одобрен' if approved else 'отклонён'}")


def update(args):
    store = Path(args.store)
    state = active_state(store)
    current = state["active_version"]
    require(current is not None, "Нет активной модели; сначала активируйте одобренную версию")
    payload, base_meta = load_version(store, current)
    feedback_path = Path(args.feedback_file).resolve()
    allow_synthetic = getattr(args, "allow_synthetic", False)
    require(not allow_synthetic or base_meta.get("allow_synthetic", False),
            "Синтетические обновления разрешены только для явно допущенной исходной модели")
    ids, yf, Xf, feedback_groups = read_csv(feedback_path, allow_synthetic=allow_synthetic)
    val_path = Path(base_meta["validation_file"])
    require(file_digest(val_path) == base_meta["validation_sha256"],
            "Контрольная выборка изменилась; сравнение версий невозможно.")
    val_ids, yv, Xv, val_groups = read_csv(val_path, allow_synthetic=base_meta.get("allow_synthetic", False))
    require_disjoint(ids, val_ids, "feedback", "контрольная")
    require(not (feedback_groups & val_groups), "Группы откликов пересекаются с контрольной выборкой")
    seen_ids = set(base_meta["trained_id_hashes"])
    require(not (feedback_groups & set(base_meta.get("trained_groups", []))),
            "Повторно используются группы обучающих наблюдений")
    overlaps = seen_ids.intersection(id_digest(v) for v in ids)
    require(not overlaps, "Новые метки содержат уже использованные примеры")
    # Копирование активной модели
    import copy
    candidate_model = copy.deepcopy(payload["model"])
    frozen_scaler = payload["scaler"]
    # Фиксированное масштабирование
    candidate_model.partial_fit(
        frozen_scaler.transform(Xf), yf,
        sample_weight=weights_for(yf, base_meta["weights"]),
    )
    # Сравнение версий
    threshold = float(payload["threshold"])
    require(math.isfinite(threshold) and 0 < threshold < 1, "Некорректный порог активной модели")
    baseline = quality(payload["model"], frozen_scaler, Xv, yv, threshold)
    candidate = quality(candidate_model, frozen_scaler, Xv, yv, threshold)
    approved = (approved_quality(candidate) and candidate["fn"] <= baseline["fn"]
                and candidate["fp"] <= baseline["fp"])
    version = next_version(store)
    updated_payload = {"model": candidate_model, "scaler": frozen_scaler,
                       "feature_names": list(FEATURES), "threshold": threshold}
    metadata = {
        **base_meta, "version": version, "previous_version": current,
        "kind": "incremental", "created_at": now_utc(),
        "approval_policy": APPROVAL_POLICY, "threshold": threshold,
        "approved": approved,
        "reason": "кандидат прошёл критерии и не ухудшает FN или FP" if approved
                  else "кандидат не прошёл критерии; сохраняется текущая модель",
        "feedback_sha256": file_digest(feedback_path),
        "feedback_examples": len(yf),
        "training_examples": base_meta["training_examples"] + len(yf),
        "trained_id_hashes": sorted(seen_ids | {id_digest(v) for v in ids}),
        "trained_groups": sorted(set(base_meta.get("trained_groups", [])) | feedback_groups),
        "baseline_metrics": baseline, "metrics": candidate,
    }
    save_version(store, version, updated_payload, metadata)
    summarize(f"Активная {current}", baseline)
    summarize(f"Кандидат {version}", candidate)
    print(f"Проверка: {'пройдена' if approved else 'не пройдена'}; активная версия {current}")
    if not approved:
        print("Кандидат не прошёл проверку и не может быть активирован.")


def promote(args):
    store = Path(args.store)
    state = active_state(store)
    _, meta = load_version(store, args.version)
    require(meta["approved"], f"Версия {args.version} не прошла проверку")
    require(meta["previous_version"] == state["active_version"],
            f"Версия {args.version} обучена на основе {meta['previous_version']}, "
            f"но сейчас активна {state['active_version']}.")
    history = state["history"]
    if args.version not in history:
        history.append(args.version)
    write_active(store, args.version, history)
    print(f"Активирована версия {args.version}. Сервис прогнозирования обновляется отдельно.")


def rollback(args):
    store = Path(args.store)
    state = active_state(store)
    require(args.version in state["history"],
            "Откат допускается только к ранее активной версии")
    _, meta = load_version(store, args.version)
    require(meta["approved"], "Нельзя активировать неодобренную модель")
    write_active(store, args.version, state["history"])
    print(f"Выполнен откат к версии {args.version}.")


def status(args):
    store = Path(args.store)
    state = active_state(store)
    print(f"Активная версия: {state['active_version'] or 'нет'}")
    folder = store / "versions"
    if not folder.exists():
        print("Модели ещё не сохранены.")
        return
    for path in sorted(folder.glob("v[0-9][0-9][0-9][0-9].json")):
        m = json_read(path)
        print(f"  {m['version']}: {m['kind']}, "
              f"{'PASS' if m['approved'] else 'FAIL'}, "
              f"FN={m['metrics']['fn']} FP={m['metrics']['fp']} "
              f"{'[ACTIVE]' if state['active_version'] == m['version'] else ''}")
    print("Реестр моделей работает отдельно от обработки предупреждений Wazuh.")


def main():
    parser = argparse.ArgumentParser(description="Обучение и версии моделей")
    sub = parser.add_subparsers(dest="command", required=True)
    initial = sub.add_parser("train", help="Начальное обучение SGD по обучающей и контрольной выборкам")
    initial.add_argument("--train-file", required=True)
    initial.add_argument("--validation-file", required=True)
    initial.add_argument("--store", default=DEFAULT_STORE)
    initial.add_argument("--allow-synthetic", action="store_true", help="Явно допустить CSV с synthetic_scenario")
    initial.set_defaults(action=train)
    inc = sub.add_parser("update", help="Обновить кандидата по новым меткам")
    inc.add_argument("--feedback-file", required=True)
    inc.add_argument("--store", default=DEFAULT_STORE)
    inc.add_argument("--allow-synthetic", action="store_true", help="Допустить синтетические CSV для эксперимента")
    inc.set_defaults(action=update)
    pr = sub.add_parser("promote", help="Активировать одобренную версию")
    pr.add_argument("--version", required=True)
    pr.add_argument("--store", default=DEFAULT_STORE)
    pr.set_defaults(action=promote)
    rb = sub.add_parser("rollback", help="Вернуться к ранее активной версии")
    rb.add_argument("--version", required=True)
    rb.add_argument("--store", default=DEFAULT_STORE)
    rb.set_defaults(action=rollback)
    st = sub.add_parser("status", help="Показать версии и результаты проверки")
    st.add_argument("--store", default=DEFAULT_STORE)
    st.set_defaults(action=status)
    args = parser.parse_args()
    try:
        args.action(args)
    except (ValueError, OSError, KeyError) as exc:
        parser.exit(2, f"Ошибка: {exc}\n")


if __name__ == "__main__":
    main()
