#!/usr/bin/env python3
"""SOC-ML SSH v3: features -> selected inference -> durable runtime status.

No active approved version: prototype-v3 shadow only.
An approved active version: production-index predictions only.
Runtime mode is published AFTER successful inference; no invented scores.
"""
from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import ssh_features
import ssh_inference
import ssh_shadow_pipeline

RUNTIME_INDEX = "soc-ml-runtime-v1"
RUNTIME_ID = "ssh-v3"
PROTOTYPE_VERSION = "prototype-v3-0002"
DEFAULT_STORE = Path(ssh_inference.DEFAULT_STORE)


def current_version(store: Path):
    """Validate the approved model, not merely active.json's string."""
    loaded = ssh_inference.load_active(store)
    return loaded[0] if loaded else None


def selection(store: Path, prototype: str = PROTOTYPE_VERSION):
    active = current_version(store)
    if active:
        return {"mode": "approved", "model_version": active}
    if not re.fullmatch(r"prototype-v3-[0-9]{4}", prototype):
        raise ValueError("Некорректная версия прототипа")
    ssh_shadow_pipeline.load_prototype(prototype)
    return {"mode": "prototype", "model_version": prototype}


def publish_runtime(client, state: dict):
    if state.get("mode") not in ("approved", "prototype"):
        raise ValueError("Недопустимый режим")
    version = state.get("model_version", "")
    if (state["mode"] == "approved" and not re.fullmatch(r"v[0-9]{4}", version)) or (
        state["mode"] == "prototype" and not re.fullmatch(r"prototype-v3-[0-9]{4}", version)
    ):
        raise ValueError("Недопустимый идентификатор модели")
    body = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "mode": state["mode"],
        "model_version": version,
        "feature_version": "v3",
    }
    # A single persistent document represents the current runtime, not a model score.
    client.index(index=RUNTIME_INDEX, id=RUNTIME_ID, body=body, refresh="wait_for")
    return body


def cycle(client, args):
    store = Path(args.store)
    state = selection(store, args.prototype)
    if not args.skip_features:
        opts = SimpleNamespace(
            days=args.days, settle_seconds=args.settle_seconds,
            alert_limit=args.alert_limit, event_limit=args.event_limit,
            history_limit=args.history_limit, source_registry=args.source_registry,
            write=args.write,
        )
        ssh_features.execute(client, opts)
    if state["mode"] == "approved":
        result = ssh_inference.run(client, str(store), write=args.write, limit=args.max_features)
        if result.get("model") != state["model_version"]:
            raise RuntimeError("Активная модель изменилась в ходе инференса")
    else:
        result = ssh_shadow_pipeline.predict(
            client, state["model_version"], write=args.write, limit=args.max_features)
    # Fail closed if operator promoted/rolled back while inference was running.
    if selection(store, args.prototype) != state:
        raise RuntimeError("Реестр изменён во время цикла. Статус не публикуется; повторите цикл")
    if args.write:
        publish_runtime(client, state)
    print(json.dumps({"status": "ok", "mode": state["mode"],
                      "version": state["model_version"], "write": args.write,
                      "result": result}, ensure_ascii=False, sort_keys=True))
    return state


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    p.add_argument("--skip-features", action="store_true")
    p.add_argument("--store", default=str(DEFAULT_STORE))
    p.add_argument("--prototype", default=PROTOTYPE_VERSION)
    p.add_argument("--days", type=int, default=2)
    p.add_argument("--settle-seconds", type=int, default=180)
    p.add_argument("--alert-limit", type=int, default=1000)
    p.add_argument("--event-limit", type=int, default=2000)
    p.add_argument("--history-limit", type=int, default=30000)
    p.add_argument("--max-features", type=int, default=5000)
    p.add_argument("--source-registry", default="/etc/soc-ml/ssh-source-registry.json")
    args = p.parse_args(argv)
    if min(args.days, args.alert_limit, args.event_limit,
           args.history_limit, args.max_features) < 1 or args.settle_seconds < 0:
        p.error("Недопустимые числовые параметры")
    return args


def main():
    args = parse_args()
    client = ssh_features.get_client()
    try:
        cycle(client, args)
        if not args.write:
            print("Предпросмотр: Indexer и модели не изменялись")
    finally:
        client.close()


if __name__ == "__main__":
    main()
