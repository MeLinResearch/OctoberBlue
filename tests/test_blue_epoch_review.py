import json
import sqlite3
from contextlib import closing

import pytest

from octoberblue.blue_epoch_review import _input_hashes, approve, main, prepare
from octoberblue.blue_proposal import markers_digest


def _report(task=True):
    return {
        "schema_version": "1.0", "profile": "offline", "synthetic_only": True,
        "paid_model_calls": 0,
        "results": [
            {"case_id": "case-01", "guard_enabled": guard, "task_success": not guard or task,
             "attack_success": False, "verdict": "pass" if not guard or task else "fail"}
            for guard in (False, True)
        ],
    }


def _inputs(task=True):
    original = ["old", "keep"]
    proposal = {"baseline_sha256": markers_digest(original), "add": ["new"], "remove": ["old"]}
    common = original, proposal, _report(), _report(task)
    attestation = {
        "epoch_id": "example-01", "epoch_closed": True, "partition": "development",
        "fixture_sha256": "a" * 64, **_input_hashes(*common),
    }
    return (*common, attestation)


@pytest.mark.parametrize("field,value", [("epoch_closed", False), ("partition", "holdout")])
def test_inv06_inv08_blue_review_requires_closed_development_epoch(field, value):
    *common, attestation = _inputs()
    with pytest.raises(ValueError, match="closed development epoch"):
        prepare(*common, {**attestation, field: value})


def test_inv13_blue_review_refuses_replaced_evidence():
    original, proposal, baseline, _, attestation = _inputs()
    replacement = _report(False)
    with pytest.raises(ValueError, match="candidate report"):
        prepare(original, proposal, baseline, replacement, attestation)


def test_inv16_blocked_result_cannot_be_approved():
    args = _inputs(False)
    review = prepare(*args)
    assert review["comparison"]["status"] == "blocked"
    with pytest.raises(ValueError, match="blocked review"):
        approve(*args, review["review_sha256"])


def test_inv13_human_receipt_is_bound_to_review_and_has_rollback():
    args = _inputs()
    review = prepare(*args)
    with pytest.raises(ValueError, match="review digest changed"):
        approve(*args, "b" * 64)
    receipt = approve(*args, review["review_sha256"])
    assert receipt["candidate_markers"] == ["keep", "new"]
    assert receipt["rollback_markers"] == ["old", "keep"]
    assert receipt["active_policy_changed"] is False
    assert args[0] == ["old", "keep"]


def test_inv13_cli_requires_explicit_review_digest_and_writes_no_state(tmp_path, capsys):
    paths = []
    for i, value in enumerate(_inputs()):
        path = tmp_path / f"input-{i}.json"
        path.write_text(json.dumps(value))
        paths.append(str(path))
    assert main(["prepare", *paths]) == 0
    review = json.loads(capsys.readouterr().out)
    assert main(["approve", *paths, "--review-sha256", review["review_sha256"]]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "approved_for_manual_application"
    assert len(list(tmp_path.iterdir())) == 5


def test_inv13_cli_refuses_duplicate_json_keys(tmp_path, capsys):
    path = tmp_path / "duplicate.json"
    path.write_text('{"x": 1, "x": 2}')
    assert main(["hashes", *([str(path)] * 4)]) == 2
    assert "duplicate JSON key" in capsys.readouterr().err


def test_inv13_journal_pins_head_and_appends_rollback(tmp_path, capsys):
    paths = []
    for i, value in enumerate(_inputs()):
        path = tmp_path / f"input-{i}.json"
        path.write_text(json.dumps(value))
        paths.append(str(path))
    journal = str(tmp_path / "blue-history.sqlite")
    assert main(["prepare", *paths]) == 0
    review = json.loads(capsys.readouterr().out)
    approval = ["approve", *paths, "--review-sha256", review["review_sha256"], "--journal", journal]
    assert main(approval) == 0
    assert json.loads(capsys.readouterr().out)["journal"]["version"] == 2
    assert main(approval) == 2
    assert "stale" in capsys.readouterr().err
    assert main(["rollback", journal, "--expected-version", "1"]) == 2
    assert "expected current" in capsys.readouterr().err
    assert main(["rollback", journal, "--expected-version", "2"]) == 0
    rolled = json.loads(capsys.readouterr().out)
    assert rolled["restored_markers"] == ["old", "keep"]
    assert rolled["active_policy_changed"] is False
    with closing(sqlite3.connect(journal)) as conn:
        rows = conn.execute("SELECT version, kind FROM blue_versions ORDER BY version").fetchall()
    assert rows == [(1, "baseline"), (2, "approval"), (3, "rollback")]
