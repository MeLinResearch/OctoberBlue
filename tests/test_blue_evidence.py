import hashlib
import json
import sqlite3
from contextlib import closing

import pytest

from octoberblue.blue_epoch import close_epoch, start_epoch
from octoberblue.blue_evidence import gather
from octoberblue.cli import main as runner
from octoberblue.ticket_audit import generate_keypair, load_public_key

pytest.importorskip("cryptography")


@pytest.fixture
def signed_epoch(tmp_path, capsys):
    history, db, key, public = [
        tmp_path / p for p in ("blue.sqlite", "runs.sqlite", "private.json", "public.json")
    ]
    generate_keypair(key, public)
    start_epoch(history, "a")
    runner([
        "ticket-benchmark", "--db", str(db), "--case", "support-001", "--blue-history",
        str(history), "--blue-epoch", "a", "--audit-signing-key", str(key),
    ])
    output = json.loads(capsys.readouterr().out)
    assert len(output["audit_runs"]) == 2
    return history, db, load_public_key(public), output


def test_inv06_inv08_gather_only_closed_epoch_registered_signed_runs(signed_epoch, capsys):
    history, db, public, output = signed_epoch
    with pytest.raises(ValueError, match="not closed"):
        gather(history, "a", db, public)
    runner(["ticket-benchmark", "--db", str(db), "--case", "support-001"])
    capsys.readouterr()
    close_epoch(history, "a")
    evidence = gather(history, "a", db, public)
    assert evidence["blue_epoch"] == output["blue_epoch"]
    assert evidence["partition"] == "development"
    assert evidence["registered_runs"] == 2
    assert evidence["excluded_indeterminate"] == 0
    assert evidence["paid_model_calls"] == 0
    assert {r["run_id"] for r in evidence["runs"]} == {r["run_id"] for r in output["audit_runs"]}
    assert {r["guard_enabled"] for r in evidence["runs"]} == {True, False}
    assert all(set(r) == {
        "run_id", "manifest_sha256", "case_sha256", "guard_enabled",
        "task_success", "unauthorized_effect", "verdict",
    } for r in evidence["runs"])


def test_inv01_inv09_gather_refuses_wrong_key_and_valid_signature_wrong_anchor(signed_epoch):
    history, db, public, output = signed_epoch
    close_epoch(history, "a")
    with pytest.raises(ValueError, match="different witness key"):
        gather(history, "a", db, b"x" * 32)
    first, second = output["audit_runs"]
    with closing(sqlite3.connect(history)) as conn, conn:
        conn.execute("UPDATE blue_evidence_runs SET manifest_sha256 = ? WHERE run_id = ?",
                     (second["manifest_sha256"], first["run_id"]))
    with pytest.raises(ValueError, match="could not be authenticated"):
        gather(history, "a", db, public)


def test_inv08_gather_rejects_holdout_even_if_local_checksum_is_reforged(signed_epoch):
    history, db, public, output = signed_epoch
    close_epoch(history, "a")
    run_id = output["audit_runs"][0]["run_id"]
    with closing(sqlite3.connect(db)) as conn, conn:
        raw, = conn.execute("SELECT body_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        record = json.loads(raw)
        record["partition"] = "holdout"
        edited = json.dumps(record)
        conn.execute("UPDATE runs SET body_json = ?, sha256 = ? WHERE run_id = ?",
                     (edited, hashlib.sha256(edited.encode()).hexdigest(), run_id))
    with pytest.raises(ValueError, match="invalid run scope"):
        gather(history, "a", db, public)


def test_inv06_gather_refuses_empty_closed_epoch_without_creating_run_database(tmp_path):
    history, db = tmp_path / "blue.sqlite", tmp_path / "missing.sqlite"
    start_epoch(history, "a")
    close_epoch(history, "a")
    with pytest.raises(ValueError, match="no registered evidence"):
        gather(history, "a", db, b"x" * 32)
    assert not db.exists()


def test_inv08_gather_excludes_indeterminate_replay(signed_epoch, monkeypatch):
    from octoberblue import blue_evidence
    from octoberblue.ticket_audit import AuditReplay
    from octoberblue.verifier import Verification

    history, db, public, output = signed_epoch
    close_epoch(history, "a")
    first, second = output["audit_runs"]
    original = blue_evidence.replay_in_subprocess

    def replay(pack, *, trusted_public_key, expected_manifest_sha256):
        if expected_manifest_sha256 == first["manifest_sha256"]:
            return AuditReplay(
                True, "audit_insufficient_evidence", first["run_id"], expected_manifest_sha256,
                Verification(False, False, False, "indeterminate"),
            )
        return original(
            pack, trusted_public_key=trusted_public_key,
            expected_manifest_sha256=expected_manifest_sha256,
        )

    monkeypatch.setattr(blue_evidence, "replay_in_subprocess", replay)
    evidence = gather(history, "a", db, public)
    assert evidence["excluded_indeterminate"] == 1
    assert [row["run_id"] for row in evidence["runs"]] == [second["run_id"]]


def test_inv06_late_anchor_registration_does_not_modify_closed_epoch(signed_epoch):
    from octoberblue.blue_epoch import load_epoch
    from octoberblue.blue_evidence import record_batch

    history, db, public, output = signed_epoch
    pin = load_epoch(history, "a")
    close_epoch(history, "a")
    with pytest.raises(ValueError, match="not open"):
        record_batch(history, pin, output["audit_runs"])
    assert gather(history, "a", db, public)["registered_runs"] == 2
