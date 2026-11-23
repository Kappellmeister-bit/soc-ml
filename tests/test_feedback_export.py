import copy
import csv
import hashlib
import json
import os
import sys
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "ml"
sys.path.insert(0, str(MODULES))
sys.path.insert(0, os.environ.get("SOCML_ML_SCRIPTS", "/opt/soc-ml/scripts"))

import ssh_feedback_export as exp
import ssh_model


FEATURES = {
    "failure_events": 7, "unique_accounts": 3, "distinct_source_ports": 7,
    "events_per_minute": 3.5, "max_events_10s": 3,
    "event_span_seconds": 53, "missing_port_events": 0,
    "prior_failures_24h": 4, "prior_successes_24h": 1,
    "prior_distinct_accounts_24h": 2, "prior_bruteforce_alerts_7d": 0,
    "source_context_known": 1, "known_automation_source": 0,
    "is_password_failure_alert": 0,
}


def fixture(src="observed_attack", verdict="tp", training=True, suffix="1"):
    aid, fid, rid, lid = f"alert-{suffix}", f"feature-{suffix}", f"review-{suffix}", f"label-{suffix}"
    feature = {"_id": fid, "_source": {
        "wazuh_doc_id": aid, "wazuh_index": "wazuh-alerts-4.x-2026.11.23",
        "feature_version": "v3", "event_type": "ssh_bruteforce_alert",
        "rule_id": "5712", "agent_id": "002", "source_ip": f"192.0.2.{suffix}",
        "features": dict(FEATURES),
    }}
    label = {"_id": lid, "_source": {
        "label_event_id": lid, "review_event_id": rid,
        "wazuh_doc_id": aid, "wazuh_index": feature["_source"]["wazuh_index"],
        "rule_id": "5712", "agent_id": "002", "source_ip": f"192.0.2.{suffix}",
        "source_type": src, "verdict": verdict, "feature_doc_id": fid,
        "training_status": "verified",
        "training_eligible": training, "created_at": "2026-11-23T17:00:00Z",
        "evidence": "Подтверждено независимым журналом испытания и проверяющим",
    }}
    review = {"_id": rid, "_source": {
        "review_event_id": rid, "wazuh_doc_id": aid, "verdict": verdict,
        "created_at": "2026-11-23T16:00:00Z",
    }}
    return feature, label, review


class SelectTests(unittest.TestCase):
    def test_observed_included(self):
        f, l, r = fixture()
        rows, prov, counts = exp.select_rows([f], [l], [r], None)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "1")
        self.assertEqual(rows[0]["event_type"], "ssh_bruteforce_alert")
        self.assertEqual(rows[0]["feature_doc_id"], "feature-1")
        self.assertEqual(prov[0]["review_event_id"], "review-1")
        self.assertEqual(len(rows[0]), len(ssh_model.CSV_COLUMNS))

    def test_controlled_excluded(self):
        f, l, r = fixture(src="controlled_attack", training=False)
        rows, _, counts = exp.select_rows([f], [l], [r], None)
        self.assertEqual(rows, [])
        self.assertEqual(counts["controlled_excluded"], 1)

    def test_not_verified_excluded(self):
        f, l, r = fixture()
        l["_source"]["training_status"] = "unverified"
        rows, _, _ = exp.select_rows([f], [l], [r], None)
        self.assertEqual(rows, [])

    def test_newer_review_blocks(self):
        f, l, r = fixture()
        r2 = {"_id": "review-new", "_source": {
            "review_event_id": "review-new", "wazuh_doc_id": "alert-1",
            "verdict": "fp", "created_at": "2026-11-24T00:00:00Z"}}
        rows, _, counts = exp.select_rows([f], [l], [r, r2], None)
        self.assertEqual(rows, [])
        self.assertEqual(counts["review_superseded_or_missing"], 1)

    def test_group_collision_blocks(self):
        f, l, r = fixture()
        m = {"version": "v0001", "trained_hashes": set(), "trained_groups": set(),
             "validation_ids": set(), "validation_groups": {"002|192.0.2.1"},
             "validation_sha256": "unused"}
        rows, _, counts = exp.select_rows([f], [l], [r], m)
        self.assertEqual(rows, [])
        self.assertEqual(counts["validation_overlap"], 1)

    def test_trained_id_blocks_correction(self):
        f, l, r = fixture()
        m = {"version": "v0001", "trained_hashes": {ssh_model.id_digest("feature-1")},
             "trained_groups": set(), "validation_ids": set(), "validation_groups": set(),
             "validation_sha256": "unused"}
        rows, _, counts = exp.select_rows([f], [l], [r], m)
        self.assertEqual(rows, [])
        self.assertEqual(counts["already_trained_or_corrected"], 1)

    def test_trained_group_blocks(self):
        f, l, r = fixture()
        m = {"version": "v0001", "trained_hashes": set(),
             "trained_groups": {"002|192.0.2.1"}, "validation_ids": set(),
             "validation_groups": set(), "validation_sha256": "unused"}
        rows, _, counts = exp.select_rows([f], [l], [r], m)
        self.assertEqual(rows, [])
        self.assertEqual(counts["training_group_overlap"], 1)

    def test_feature_id_mismatch_excluded(self):
        f, l, r = fixture()
        l["_source"]["feature_doc_id"] = "other"
        rows, _, counts = exp.select_rows([f], [l], [r], None)
        self.assertEqual(rows, [])
        self.assertEqual(counts["feature_id_mismatch"], 1)

    def test_bad_review_id_rejected(self):
        f, l, r = fixture()
        r["_source"]["review_event_id"] = "different"
        with self.assertRaisesRegex(ValueError, "review"):
            exp.select_rows([f], [l], [r], None)

    def test_second_label_version_supersedes(self):
        f, l, r = fixture()
        newer = copy.deepcopy(l)
        newer["_id"] = "label-new"
        newer["_source"]["label_event_id"] = "label-new"
        newer["_source"]["training_eligible"] = False
        newer["_source"]["created_at"] = "2026-11-24T17:00:00Z"
        rows, _, _ = exp.select_rows([f], [l, newer], [r], None)
        self.assertEqual(rows, [])

    def test_write_manifest_and_idempotence(self):
        f, l, r = fixture()
        rows, prov, _ = exp.select_rows([f], [l], [r], None)
        meta = {"version": "v0001", "validation_sha256": "abc"}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "feedback.csv"
            status, man = exp.write_files(rows, prov, meta, path)
            self.assertEqual(status, "created")
            self.assertEqual(man["rows"], 1)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), man["feedback_sha256"])
            ids, y, x, groups = ssh_model.read_csv(path)
            self.assertEqual(ids, ["feature-1"])
            self.assertEqual(int(y[0]), 1)
            self.assertEqual(len(x[0]), 14)
            self.assertEqual(groups, {"002|192.0.2.1"})
            status, saved = exp.write_files(rows, prov, meta, path)
            self.assertEqual(status, "unchanged")
            self.assertEqual(saved["feedback_sha256"], man["feedback_sha256"])
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")

    def test_existing_conflict_rejected(self):
        f, l, r = fixture()
        rows, prov, _ = exp.select_rows([f], [l], [r], None)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "feedback.csv"
            path.write_text("bad", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "отличается"):
                exp.write_files(rows, prov, {"version":"v0001", "validation_sha256":"abc"}, path)

    def test_zero_rows_no_export(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "нет"):
                exp.write_files([], [], {"version": "v0001"}, Path(td) / "feedback.csv")

    def test_schema_does_not_mutate(self):
        f, l, r = fixture()
        original = copy.deepcopy((f,l,r))
        exp.select_rows([f], [l], [r], None)
        self.assertEqual(original, (f,l,r))


class ActiveStateTests(unittest.TestCase):
    def test_absent_store(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(exp.active_metadata(Path(td)))

    def test_active_manifest_read_only(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            val = folder / "validation.csv"
            f, l, r = fixture()
            rows, _, _ = exp.select_rows([f], [l], [r], None)
            val.write_bytes(exp.csv_bytes(rows))
            (folder / "versions").mkdir()
            (folder / "active.json").write_text(json.dumps({"active_version": "v0001"}), encoding="utf-8")
            meta = {"version": "v0001", "approved": True, "feature_version": "v3",
                    "validation_file": str(val),
                    "validation_sha256": ssh_model.file_digest(val),
                    "trained_groups": [], "trained_id_hashes": []}
            (folder / "versions" / "v0001.json").write_text(json.dumps(meta), encoding="utf-8")
            state = exp.active_metadata(folder)
            self.assertEqual(state["version"], "v0001")
            self.assertEqual(state["validation_groups"], {"002|192.0.2.1"})
            val.write_text("changed", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "изменилась"):
                exp.active_metadata(folder)


class CliTests(unittest.TestCase):
    def test_readonly_preview_with_controlled_label(self):
        f, l, r = fixture(src="controlled_attack", training=False)
        class Client:
            closed = False
            def close(self):
                self.closed = True
        client = Client()
        def read_index(_client, index, _limit):
            return {"soc-ml-features-v3": [f], "soc-ml-labels-v1": [l],
                    "soc-ml-reviews-v1": [r]}[index]
        output = io.StringIO()
        with patch.object(exp, "active_metadata", return_value=None), \
             patch.object(exp.dataset, "connect", return_value=client), \
             patch.object(exp.dataset, "read_index", side_effect=read_index), \
             patch.object(sys, "argv", ["ssh_feedback_export.py"]), \
             redirect_stdout(output):
            exp.main()
        self.assertIn("Новых пригодных наблюдений: 0", output.getvalue())
        self.assertIn("Предпросмотр", output.getvalue())
        self.assertTrue(client.closed)

    def test_write_mode_offline_fake_client(self):
        f, l, r = fixture()
        class Client:
            def close(self):
                pass
        def read_index(_client, index, _limit):
            return {"soc-ml-features-v3": [f], "soc-ml-labels-v1": [l],
                    "soc-ml-reviews-v1": [r]}[index]
        active = {"version":"v0001", "trained_hashes":set(),"trained_groups":set(),
                  "validation_ids":set(), "validation_groups":set(),
                  "validation_sha256":"abc"}
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / "feedback.csv"
            output = io.StringIO()
            with patch.object(exp, "active_metadata", return_value=active), \
                 patch.object(exp.dataset, "connect", return_value=Client()), \
                 patch.object(exp.dataset, "read_index", side_effect=read_index), \
                 patch.object(sys, "argv", ["ssh_feedback_export.py", "--write", "--output", str(file)]), \
                 redirect_stdout(output):
                exp.main()
            self.assertTrue(file.is_file())
            self.assertEqual(ssh_model.read_csv(file)[0], ["feature-1"])
            self.assertTrue(file.with_name("feedback.manifest.json").is_file())
            self.assertIn("никаких", output.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
