#!/usr/bin/env python3
"""Build an audited, labeled Windows-4625 training CSV from Wazuh Indexer.

Read-only for OpenSearch. Does not train or deploy a model.
Run on the same Ubuntu VM that hosts Wazuh Indexer.
"""

import argparse
import csv
import math
import os
from collections import Counter
from getpass import getpass
from pathlib import Path

from opensearchpy import OpenSearch, helpers

FEATURE_INDEX = "soc-ml-features-v1"
LABEL_INDEX = "soc-ml-labels-v1"
EXPECTED_TYPE = "windows_failed_logon"
EXPECTED_VERSION = "v1"
FEATURE_NAMES = (
    "failed_attempts",
    "unique_accounts",
    "avg_attempts_per_minute",
    "max_attempts_10s",
    "time_span_seconds",
    "is_loopback",
    "source_ip_missing",
    "interactive_logons",
)
FIELDS = (
    "feature_doc_id", "label", "window_start", "agent_id", "source_ip",
    "event_type", "feature_version", "label_source", *FEATURE_NAMES
)


def connect():
    client = OpenSearch(
        hosts=[{"host": "127.0.0.1", "port": 9200}],
        http_auth=("admin", getpass("Wazuh Indexer admin password: ")),
        use_ssl=True,
        verify_certs=True,
        ca_certs="/etc/wazuh-indexer/certs/root-ca.pem",
        ssl_assert_hostname=False,
        timeout=30,
    )
    if not client.ping():
        raise RuntimeError("Cannot connect to Wazuh Indexer")
    return client


def chunks(items, n=200):
    for offset in range(0, len(items), n):
        yield items[offset:offset + n]


def validated_row(feature_id, label_document, feature_document):
    label = label_document.get("label")
    if type(label) is not int or label not in (0, 1):
        raise ValueError("label must be numeric 0 or 1")
    if label_document.get("event_type") != EXPECTED_TYPE:
        raise ValueError("unexpected label event_type")
    if label_document.get("feature_version") != EXPECTED_VERSION:
        raise ValueError("unexpected label feature_version")
    if feature_document.get("event_type") != EXPECTED_TYPE:
        raise ValueError("unexpected feature event_type")
    if feature_document.get("feature_version") != EXPECTED_VERSION:
        raise ValueError("unexpected feature feature_version")
    if not feature_document.get("window_start"):
        raise ValueError("missing window_start")

    vector = feature_document.get("features") or {}
    row = {
        "feature_doc_id": feature_id,
        "label": label,
        "window_start": feature_document["window_start"],
        "agent_id": feature_document.get("agent_id", ""),
        "source_ip": feature_document.get("source_ip", ""),
        "event_type": EXPECTED_TYPE,
        "feature_version": EXPECTED_VERSION,
        "label_source": label_document.get("label_source", ""),
    }
    for name in FEATURE_NAMES:
        value = vector.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"missing/non-numeric feature: {name}")
        if not math.isfinite(value):
            raise ValueError(f"non-finite feature: {name}")
        row[name] = value
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", default="/opt/soc-ml/data/labeled_windows_v1.csv",
        help="CSV output path (contains source IP metadata; keep private)",
    )
    args = parser.parse_args()
    client = connect()
    for name in (FEATURE_INDEX, LABEL_INDEX):
        if not client.indices.exists(index=name):
            raise RuntimeError(f"Missing index: {name}")

    label_docs = {}
    duplicate_labels = 0
    invalid_labels = 0
    for hit in helpers.scan(
        client, index=LABEL_INDEX,
        query={"query": {"match_all": {}}},
        size=200, scroll="2m", clear_scroll=True,
        request_timeout=60,
    ):
        label = hit.get("_source", {})
        feature_id = label.get("feature_doc_id")
        if not isinstance(feature_id, str) or not feature_id:
            invalid_labels += 1
            continue
        if feature_id in label_docs:
            duplicate_labels += 1
            continue
        label_docs[feature_id] = label

    rows, missing, rejected = [], [], []
    for batch in chunks(list(label_docs)):
        reply = client.mget(index=FEATURE_INDEX, body={"ids": batch})
        for doc in reply.get("docs", []):
            doc_id = doc["_id"]
            if not doc.get("found"):
                missing.append(doc_id)
                continue
            try:
                rows.append(validated_row(doc_id, label_docs[doc_id], doc["_source"]))
            except ValueError as exc:
                rejected.append((doc_id, str(exc)))

    rows.sort(key=lambda row: (row["window_start"], row["feature_doc_id"]))
    counts = Counter(row["label"] for row in rows)
    print(f"Label documents:            {len(label_docs)}")
    print(f"Valid joined examples:      {len(rows)}")
    print(f"  Benign (label 0):         {counts[0]}")
    print(f"  Attack (label 1):         {counts[1]}")
    print(f"Missing feature documents:  {len(missing)}")
    print(f"Rejected mismatched rows:   {len(rejected)}")
    print(f"Duplicate label references: {duplicate_labels}")
    print(f"Labels without feature ID:  {invalid_labels}")
    for doc_id in missing[:3]:
        print(f"  Missing feature ID: {doc_id[:16]}...")
    for doc_id, reason in rejected[:3]:
        print(f"  Rejected {doc_id[:16]}...: {reason}")

    if not rows:
        print("No export: no valid labeled examples yet.")
        return

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Readable only by the current user. Avoid accidentally overwriting with looser permissions.
    fd = os.open(str(output), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Exported: {output} (permissions 0600)")
    if counts[0] == 0 or counts[1] == 0:
        print("Not ready to train: both classes are required.")
    elif min(counts.values()) < 20:
        print("Both classes present, but still too few examples for meaningful validation.")
    else:
        print("Enough examples for a preliminary split; validate scenario diversity before training.")


if __name__ == "__main__":
    main()
