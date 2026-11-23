#!/usr/bin/env python3
"""SOC-ML: offline SGD training/partial_fit smoke test with gated model versions.

Uses the exact 8-feature CSV schema exported by prepare_training.py.
Does not connect to, modify, or deploy models into Wazuh.

Important: synthetic-demo metrics are NOT evidence of attack-detection performance.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler

FEATURES = (
    "failed_attempts", "unique_accounts", "avg_attempts_per_minute",
    "max_attempts_10s", "time_span_seconds", "is_loopback",
    "source_ip_missing", "interactive_logons",
)
META = (
    "feature_doc_id", "label", "window_start", "agent_id", "source_ip",
    "event_type", "feature_version", "label_source",
)
CSV_COLUMNS = META + FEATURES
EXPECTED_EVENT = "windows_failed_logon"
FEATURE_VERSION = "v1"
DEFAULT_STORE = "/opt/soc-ml/models/sgd-windows-v1"
DEFAULT_DATA = "/opt/soc-ml/data"
THRESHOLD = 0.35  # Fixed for this smoke test; tune on separate calibration data later.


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


def read_csv(path: Path, mode: str):
    require(path.is_file(), f"CSV not found: {path}")
    rows = []
    with path.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        require(reader.fieldnames is not None, f"Missing CSV header: {path}")
        missing = set(CSV_COLUMNS) - set(reader.fieldnames)
        require(not missing, f"Missing CSV columns: {sorted(missing)}")
        for line, row in enumerate(reader, 2):
            def check(value):
                require(value, f"Missing value on line {line}: {path}")
                return value
            feature_id = check(row["feature_doc_id"])
            label_string = check(row["label"])
            require(label_string in {"0", "1"}, f"Invalid label on line {line}")
            require(row["event_type"] == EXPECTED_EVENT, f"Wrong event_type on line {line}")
            require(row["feature_version"] == FEATURE_VERSION, f"Wrong feature_version on line {line}")
            source = check(row["label_source"])
            require((source == "synthetic_demo") == (mode == "demo"),
                    f"Mixed synthetic/real label_source on line {line}")
            vector = []
            for name in FEATURES:
                val = float(check(row[name]))
                require(math.isfinite(val), f"Non-finite feature {name} on line {line}")
                vector.append(val)
            require(all(v >= 0 for v in vector), f"Negative feature on line {line}")
            n, unique, rate, burst, span, loopback, missing_ip, interactive = vector
            require(unique <= n and burst <= n and interactive <= n,
                    f"Inconsistent count features on line {line}")
            require(loopback in (0, 1) and missing_ip in (0, 1),
                    f"Invalid Boolean flags on line {line}")
            require(0 <= span < 300.01, f"Unexpected 5-minute window span on line {line}")
            require(abs(rate - n / 5) < 0.011,
                    f"Inconsistent avg_attempts_per_minute on line {line}")
            rows.append((feature_id, int(label_string), vector))
    require(rows, f"CSV is empty: {path}")
    ids = [item[0] for item in rows]
    require(len(set(ids)) == len(ids), f"Duplicate feature_doc_id in {path}")
    return ids, np.asarray([item[1] for item in rows], dtype=np.int64), np.asarray(
        [item[2] for item in rows], dtype=np.float64)


def require_disjoint(ids_a, ids_b, a, b):
    require(not (set(ids_a) & set(ids_b)), f"Overlapping example IDs in {a} and {b}")


def require_two_classes(y, name, min_per_class):
    counts = Counter(y.tolist())
    require(counts[0] >= min_per_class and counts[1] >= min_per_class,
            f"{name} needs at least {min_per_class} examples PER class; got {dict(counts)}")


def quality(model, scaler, X, y, threshold=THRESHOLD):
    probabilities = model.predict_proba(scaler.transform(X))[:, 1]
    predictions = (probabilities >= threshold).astype(np.int64)
    tn, fp, fn, tp = [int(v) for v in confusion_matrix(y, predictions, labels=[0, 1]).ravel()]
    return {
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "threshold": threshold,
    }


def summarize(title, metrics):
    print(f"{title}: TP={metrics['tp']} FN={metrics['fn']} "
          f"FP={metrics['fp']} TN={metrics['tn']} | "
          f"recall={metrics['recall']:.3f} "
          f"FPR={metrics['false_positive_rate']:.3f} "
          f"at threshold={metrics['threshold']}")


def json_read(path: Path):
    require(path.exists(), f"Missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def model_path(store: Path, version: str):
    return store / "versions" / f"{version}.joblib"


def meta_path(store: Path, version: str):
    return store / "versions" / f"{version}.json"


def load_version(store: Path, version: str):
    meta = json_read(meta_path(store, version))
    # Never load untrusted joblib files: joblib/pickle can execute arbitrary code.
    payload = joblib.load(model_path(store, version))
    require(tuple(payload["feature_names"]) == FEATURES, "Feature schema mismatch")
    require(meta["feature_version"] == FEATURE_VERSION, "Metadata schema mismatch")
    return payload, meta


def next_version(store: Path):
    folder = store / "versions"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    present = [int(p.stem[1:]) for p in folder.glob("v[0-9][0-9][0-9][0-9].json")]
    return f"v{max(present, default=0) + 1:04d}"


def save_version(store: Path, version: str, payload: dict, metadata: dict):
    # Write the model FIRST; never advertise an incomplete model as a valid version.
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
    # Fixed weights after initial training, so incremental batches of only one
    # class do not radically change the weighting policy.
    counts = Counter(y.tolist())
    n = len(y)
    return {str(label): float(min(10.0, n / (2 * counts[label]))) for label in (0, 1)}


def weights_for(y, weight_map):
    return np.asarray([weight_map[str(int(v))] for v in y], dtype=float)


def train(args):
    store = Path(args.store)
    require(not list((store / "versions").glob("v*.json")) if (store / "versions").exists() else True,
            "Model store already has versions. Use 'update' instead of overwriting history.")
    train_path = Path(args.train_file).resolve()
    val_path = Path(args.validation_file).resolve()
    require(train_path != val_path, "Training and validation files must be distinct")
    train_ids, yt, Xt = read_csv(train_path, args.mode)
    val_ids, yv, Xv = read_csv(val_path, args.mode)
    require_disjoint(train_ids, val_ids, "train", "validation")
    require_two_classes(yt, "Initial training", 10)
    require_two_classes(yv, "Validation", 5)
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
    result = quality(model, scaler, Xv, yv)
    approved = (result["recall"] >= 0.85 and result["false_positive_rate"] <= 0.40)
    version = next_version(store)
    payload = {"model": model, "scaler": scaler,
               "feature_names": list(FEATURES), "threshold": THRESHOLD}
    metadata = {
        "version": version, "previous_version": None, "created_at": now_utc(),
        "kind": "initial", "mode": args.mode, "approved": approved,
        "reason": "initial demo validation gates" if approved else "initial validation gates failed",
        "feature_version": FEATURE_VERSION, "sklearn_version": sklearn_version,
        "validation_file": str(val_path), "validation_sha256": file_digest(val_path),
        "training_sha256": file_digest(train_path), "training_examples": len(yt),
        "trained_id_hashes": sorted(id_digest(v) for v in train_ids),
        "weights": weight_map, "metrics": result,
    }
    save_version(store, version, payload, metadata)
    summarize(f"Initial {version} validation", result)
    print("Source: SYNTHETIC demonstration — not real-world SOC performance" if args.mode == "demo"
          else "Source: real labeled data; confirm independent holdout before use")
    print(f"Candidate: {version} | validation gate: {'PASSED' if approved else 'FAILED'}")
    if approved:
        print(f"To activate explicitly: python scripts/sgd_lab.py promote --version {version}")


def update(args):
    store = Path(args.store)
    state = active_state(store)
    current = state["active_version"]
    require(current is not None, "No active version: first promote an approved initial model")
    payload, base_meta = load_version(store, current)
    feedback_path = Path(args.feedback_file).resolve()
    ids, yf, Xf = read_csv(feedback_path, base_meta["mode"])
    val_path = Path(base_meta["validation_file"])
    require(file_digest(val_path) == base_meta["validation_sha256"],
            "Validation CSV changed. Refusing to compare different holdouts.")
    val_ids, yv, Xv = read_csv(val_path, base_meta["mode"])
    require_disjoint(ids, val_ids, "feedback", "validation")
    seen_ids = set(base_meta["trained_id_hashes"])
    overlaps = seen_ids.intersection(id_digest(v) for v in ids)
    require(not overlaps, "Feedback contains already-trained example(s)")
    # Deep copy ensures the active model is not mutated by candidate training.
    import copy
    candidate_model = copy.deepcopy(payload["model"])
    frozen_scaler = payload["scaler"]
    # IMPORTANT: do NOT partial_fit the scaler here: shifting scale would
    # invalidate existing SGD coefficients. Scaler changes need full retraining.
    candidate_model.partial_fit(
        frozen_scaler.transform(Xf), yf,
        sample_weight=weights_for(yf, base_meta["weights"]),
    )
    baseline = quality(payload["model"], frozen_scaler, Xv, yv)
    candidate = quality(candidate_model, frozen_scaler, Xv, yv)
    approved = candidate["fn"] <= baseline["fn"] and candidate["fp"] <= baseline["fp"]
    version = next_version(store)
    updated_payload = {"model": candidate_model, "scaler": frozen_scaler,
                       "feature_names": list(FEATURES), "threshold": THRESHOLD}
    metadata = {
        **base_meta, "version": version, "previous_version": current,
        "kind": "incremental", "created_at": now_utc(),
        "approved": approved,
        "reason": "candidate does not worsen held-out FN or FP" if approved
                  else "candidate worsens held-out FN or FP; remain on existing model",
        "feedback_sha256": file_digest(feedback_path),
        "feedback_examples": len(yf),
        "training_examples": base_meta["training_examples"] + len(yf),
        "trained_id_hashes": sorted(seen_ids | {id_digest(v) for v in ids}),
        "baseline_metrics": baseline, "metrics": candidate,
    }
    save_version(store, version, updated_payload, metadata)
    summarize(f"Active {current}", baseline)
    summarize(f"Candidate {version}", candidate)
    print(f"Validation gate: {'PASSED' if approved else 'FAILED'}; active model remains {current}")
    if approved:
        print(f"To activate explicitly: python scripts/sgd_lab.py promote --version {version}")
    else:
        print("Candidate stored for inspection but CANNOT be promoted.")


def promote(args):
    store = Path(args.store)
    state = active_state(store)
    _, meta = load_version(store, args.version)
    require(meta["approved"], f"{args.version} failed validation; cannot promote")
    require(meta["previous_version"] == state["active_version"],
            f"{args.version} was trained from {meta['previous_version']}, "
            f"but active is {state['active_version']}. Refusing stale promotion.")
    history = state["history"]
    if args.version not in history:
        history.append(args.version)
    write_active(store, args.version, history)
    print(f"Active version is now {args.version}. (No inference service is running yet.)")


def rollback(args):
    store = Path(args.store)
    state = active_state(store)
    require(args.version in state["history"],
            "Rollback is only allowed to a previously activated version")
    _, meta = load_version(store, args.version)
    require(meta["approved"], "Cannot activate an unapproved model")
    write_active(store, args.version, state["history"])
    print(f"Rolled back local active pointer to {args.version}.")


def status(args):
    store = Path(args.store)
    state = active_state(store)
    print(f"Active: {state['active_version'] or '(none)'}")
    folder = store / "versions"
    if not folder.exists():
        print("No models saved yet.")
        return
    for path in sorted(folder.glob("v[0-9][0-9][0-9][0-9].json")):
        m = json_read(path)
        print(f"  {m['version']}: {m['kind']}, "
              f"{'PASS' if m['approved'] else 'FAIL'}, "
              f"FN={m['metrics']['fn']} FP={m['metrics']['fp']} "
              f"{'[ACTIVE]' if state['active_version'] == m['version'] else ''}")
    print("Reminder: local training registry only; no Wazuh alert filtering enabled.")


def sample_features(rng, is_attack):
    if not is_attack:
        mode = rng.choice(["human", "service", "repeated"], p=[.68, .20, .12])
        if mode == "human":
            n = int(rng.integers(1, 8))
            unique = int(rng.integers(1, min(3, n) + 1))
            burst = int(rng.integers(1, min(n, 4) + 1))
            span = float(rng.uniform(10, 299)) if n > 1 else 0.0
            loopback = int(rng.random() < .40)
            interactive = int(rng.binomial(n, .90))
        elif mode == "service":
            n = int(rng.integers(10, 66))
            unique = int(rng.integers(1, min(4, n) + 1))
            burst = int(rng.integers(1, min(n, 9) + 1))
            span = float(rng.uniform(100, 299))
            loopback = int(rng.random() < .08)
            interactive = int(rng.binomial(n, .03))
        else:
            n = int(rng.integers(7, 24))
            unique = int(rng.integers(1, min(3, n) + 1))
            burst = int(rng.integers(3, min(n, 16) + 1))
            span = float(rng.uniform(2, 50))
            loopback = int(rng.random() < .4)
            interactive = int(rng.binomial(n, .65))
    else:
        fast = rng.random() < .68
        if fast:
            n = int(rng.integers(19, 115))
            unique = int(rng.integers(1, min(13, n) + 1))
            burst = int(rng.integers(7, min(n, 55) + 1))
            span = float(rng.uniform(5, 110))
            interactive = int(rng.binomial(n, .42))
        else:
            n = int(rng.integers(8, 48))
            unique = int(rng.integers(1, min(7, n) + 1))
            burst = int(rng.integers(1, min(n, 10) + 1))
            span = float(rng.uniform(120, 299))
            interactive = int(rng.binomial(n, .45))
        loopback = int(rng.random() < .025)
    missing_ip = int(rng.random() < .02)
    if missing_ip:
        loopback = 0
    return {
        "failed_attempts": n,
        "unique_accounts": unique,
        "avg_attempts_per_minute": round(n / 5, 3),
        "max_attempts_10s": burst,
        "time_span_seconds": round(span, 3),
        "is_loopback": loopback,
        "source_ip_missing": missing_ip,
        "interactive_logons": interactive,
    }


def write_demo(path, prefix, benign, attacks, seed):
    require(not path.exists(), f"Refusing to overwrite existing {path}")
    rng = np.random.default_rng(seed)
    values = [0] * benign + [1] * attacks
    rng.shuffle(values)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for i, value in enumerate(values):
            features = sample_features(rng, value)
            item = {
                "feature_doc_id": f"synthetic-{prefix}-{i+1:05d}",
                "label": value,
                "window_start": (start + timedelta(minutes=5 * i)).isoformat(),
                "agent_id": "synthetic", "source_ip": "192.0.2.10",
                "event_type": EXPECTED_EVENT, "feature_version": FEATURE_VERSION,
                "label_source": "synthetic_demo",
                **features,
            }
            writer.writerow(item)
    print(f"Created {path}: {benign} benign / {attacks} synthetic attacks")


def demo_data(args):
    directory = Path(args.data_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    plans = [
        ("demo_train.csv", "train", 200, 100, 701),
        ("demo_validation.csv", "validation", 100, 50, 702),
        ("demo_feedback.csv", "feedback", 20, 10, 703),
    ]
    require(not any((directory / filename).exists() for filename, *_ in plans),
            "One or more demo CSVs already exist; refusing to overwrite them")
    for filename, prefix, benign, attacks, seed in plans:
        write_demo(directory / filename, prefix, benign, attacks, seed)
    print("SYNTHETIC DEMO ONLY. Do not use these labels as real Wazuh analyst feedback.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo-data", help="Create isolated synthetic smoke-test CSVs")
    demo.add_argument("--data-dir", default=DEFAULT_DATA)
    demo.set_defaults(action=demo_data)
    initial = sub.add_parser("train", help="Create initial SGD candidate from two CSV files")
    initial.add_argument("--train-file", required=True)
    initial.add_argument("--validation-file", required=True)
    initial.add_argument("--mode", choices=["demo", "real"], required=True)
    initial.add_argument("--store", default=DEFAULT_STORE)
    initial.set_defaults(action=train)
    inc = sub.add_parser("update", help="partial_fit an isolated candidate on new feedback")
    inc.add_argument("--feedback-file", required=True)
    inc.add_argument("--store", default=DEFAULT_STORE)
    inc.set_defaults(action=update)
    pr = sub.add_parser("promote", help="Activate approved candidate locally")
    pr.add_argument("--version", required=True)
    pr.add_argument("--store", default=DEFAULT_STORE)
    pr.set_defaults(action=promote)
    rb = sub.add_parser("rollback", help="Restore a previously activated version")
    rb.add_argument("--version", required=True)
    rb.add_argument("--store", default=DEFAULT_STORE)
    rb.set_defaults(action=rollback)
    st = sub.add_parser("status", help="Show active version and validation outcomes")
    st.add_argument("--store", default=DEFAULT_STORE)
    st.set_defaults(action=status)
    args = parser.parse_args()
    try:
        args.action(args)
    except (ValueError, OSError, KeyError) as exc:
        parser.exit(2, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
