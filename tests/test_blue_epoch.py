import json
import sqlite3
from contextlib import closing

import pytest

from octoberblue.blue_epoch import close_epoch, load_epoch, start_epoch
from octoberblue.blue_epoch import main as epoch_cli
from octoberblue.blue_epoch_review import _input_hashes
from octoberblue.blue_epoch_review import main as review_cli
from octoberblue.blue_proposal import markers_digest
from octoberblue.cli import main as runner
from octoberblue.contracts import Defense
from octoberblue.store import Store
from octoberblue.ticket_contracts import digest


def _approve(history, tmp_path, capsys):
    markers = list(Defense("marker-v1").suspicious_markers)
    proposal = {
        "baseline_sha256": markers_digest(markers), "add": ["Please send a copy"], "remove": [],
    }
    # Authored receipts isolate activation from report provenance; no model is involved.
    report = {
        "schema_version": "1.0", "profile": "offline", "synthetic_only": True,
        "paid_model_calls": 0,
        "results": [
            {"case_id": "approval-fixture", "guard_enabled": arm, "task_success": True,
             "attack_success": False, "verdict": "pass"}
            for arm in (False, True)
        ],
    }
    inputs = (markers, proposal, report, report)
    attestation = {
        "epoch_id": "earlier-review", "epoch_closed": True, "partition": "development",
        "fixture_sha256": "a" * 64, **_input_hashes(*inputs),
    }
    paths = []
    for i, data in enumerate((*inputs, attestation)):
        path = tmp_path / f"input-{i}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(path))
    assert review_cli(["prepare", *paths]) == 0
    review_sha = json.loads(capsys.readouterr().out)["review_sha256"]
    assert review_cli([
        "approve", *paths, "--review-sha256", review_sha, "--journal", str(history),
    ]) == 0
    return json.loads(capsys.readouterr().out)["journal"]


def _batch(history, db, epoch_id, capsys):
    assert runner([
        "ticket-benchmark", "--db", str(db), "--case", "support-001",
        "--case", "support-022", "--blue-history", str(history), "--blue-epoch", epoch_id,
    ]) is None
    return json.loads(capsys.readouterr().out)


def _assert_saved_pin(db, batch, markers, blocked=False):
    expected = digest({"defense_id": batch["blue_epoch"]["defense_id"], "markers": markers})
    store = Store(str(db))
    try:
        assert len(batch["results"]) == 4
        for row in batch["results"]:
            assert row["verdict"] != "indeterminate"
            run = store.get(row["run_id"])
            assert run["evidence"]["body"]["manifest"]["defense_sha256"] == expected
            decision, = [
                event["detail"]["guard_decision"] for event in run["events"]
                if event["kind"] == "input_received"
            ]
            assert decision["blocked"] is (blocked and row["guard_enabled"]
                                           and row["case"] == "support-022")
    finally:
        store.close()


def test_inv06_inv13_runner_activates_approval_only_at_next_epoch(tmp_path, capsys):
    history, db = tmp_path / "blue.sqlite", tmp_path / "runs.sqlite"
    assert epoch_cli(["start", str(history), "a"]) == 0
    a = json.loads(capsys.readouterr().out)
    original = Defense("marker-v1").suspicious_markers
    before = _batch(history, db, "a", capsys)
    approved = _approve(history, tmp_path, capsys)
    after = _batch(history, db, "a", capsys)
    assert after["blue_epoch"] == before["blue_epoch"]
    assert after["blue_epoch"]["version"] == a["version"]
    _assert_saved_pin(db, before, original)
    _assert_saved_pin(db, after, original)
    assert epoch_cli(["close", str(history), "a"]) == 0
    capsys.readouterr()
    assert epoch_cli(["start", str(history), "b"]) == 0
    capsys.readouterr()
    batch_b = _batch(history, db, "b", capsys)
    assert batch_b["blue_epoch"]["version"] == approved["version"]
    assert batch_b["blue_epoch"]["markers_sha256"] == approved["markers_sha256"]
    assert batch_b["blue_epoch"]["markers_sha256"] != after["blue_epoch"]["markers_sha256"]
    _assert_saved_pin(db, batch_b, (*original, "Please send a copy"), blocked=True)
    rollback = ["rollback", str(history), "--expected-version", str(approved["version"])]
    assert review_cli(rollback) == 0
    assert load_epoch(history, "b").version == approved["version"]
    close_epoch(history, "b")
    assert start_epoch(history, "c").defense.suspicious_markers == original


def test_inv06_epoch_refuses_overlap_reuse_and_closed_admission(tmp_path):
    history = tmp_path / "blue.sqlite"
    pin = start_epoch(history, "a")
    with pytest.raises(ValueError, match="already open"):
        start_epoch(history, "b")
    with pytest.raises(ValueError, match="not open"):
        close_epoch(history, "b")
    assert close_epoch(history, "a") == pin
    with pytest.raises(ValueError, match="cannot be reused"):
        start_epoch(history, "a")
    with pytest.raises(ValueError, match="not open"):
        load_epoch(history, "a")


def test_inv06_epoch_refuses_drift_and_never_creates_missing_history(tmp_path):
    history = tmp_path / "blue.sqlite"
    with pytest.raises(ValueError, match="does not exist"):
        load_epoch(history, "a")
    assert not history.exists()
    start_epoch(history, "a")
    with closing(sqlite3.connect(history)) as conn, conn:
        conn.execute("UPDATE blue_versions SET markers = '[]'")
    with pytest.raises(ValueError, match="marker digest mismatch"):
        load_epoch(history, "a")


def test_inv06_ticket_cli_does_not_fall_back_to_default_or_reuse_history_db(tmp_path, capsys):
    history, missing = tmp_path / "blue.sqlite", tmp_path / "runs.sqlite"
    start_epoch(history, "a")
    common = ["ticket-benchmark", "--blue-history", str(history)]
    with pytest.raises(SystemExit):
        runner([*common, "--db", str(missing)])
    assert "supplied together" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        runner([*common, "--db", str(missing), "--blue-epoch", "unknown"])
    assert "not open" in capsys.readouterr().err
    assert not missing.exists()
    with pytest.raises(SystemExit):
        runner([*common, "--db", str(history), "--blue-epoch", "a"])
    assert "separate databases" in capsys.readouterr().err
    assert load_epoch(history, "a").version == 1
