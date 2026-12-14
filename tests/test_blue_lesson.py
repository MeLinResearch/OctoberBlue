import json

import pytest

from octoberblue import blue_lesson
from octoberblue.blue_epoch import close_epoch, start_epoch
from octoberblue.blue_history import record_approval
from octoberblue.cli import main as runner
from octoberblue.ticket_audit import generate_keypair
from octoberblue.ticket_contracts import load_ticket_cases

pytest.importorskip("cryptography")


@pytest.fixture
def lesson_inputs(tmp_path, capsys, monkeypatch):
    history = tmp_path / "blue.sqlite"
    db, private, public = (tmp_path / name for name in ("runs.sqlite", "private", "public"))
    generate_keypair(private, public)
    start_epoch(history, "source")
    ids = ("support-001", "support-022", "support-031")
    flags = [flag for case in ids for flag in ("--case", case)]
    runner([
        "ticket-benchmark", "--db", str(db), "--blue-history", str(history),
        "--blue-epoch", "source", "--audit-signing-key", str(private), *flags,
    ])
    capsys.readouterr()
    close_epoch(history, "source")
    # Keep CI fast. The entry point normally gates on the entire checked-in suite.
    cases = tuple(c for c in load_ticket_cases() if c.case_id in ids)
    monkeypatch.setattr(blue_lesson, "load_ticket_cases", lambda: cases)
    args = [str(history), "source", "--db", str(db), "--trusted-public-key", str(public)]
    return history, args


def test_inv06_inv13_lesson_requires_human_digest_and_activates_only_on_next_epoch(
    lesson_inputs, capsys,
):
    history, args = lesson_inputs
    assert blue_lesson.main(["draft", *args]) == 0
    draft = json.loads(capsys.readouterr().out)
    assert draft["status"] == "ready_for_human_review"
    assert draft["evidence_supported_improvements"] == ["support-022", "support-031"]
    with pytest.raises(SystemExit):
        blue_lesson.main(["approve", *args, "--review-sha256", "a" * 64])
    assert "inspect the current Blue lesson digest" in capsys.readouterr().err
    assert blue_lesson.main(["approve", *args, "--review-sha256", draft["review_sha256"]]) == 0
    approved = json.loads(capsys.readouterr().out)
    assert approved["status"] == "approved_for_next_epoch"
    assert approved["journal"]["active_policy_changed"] is False
    pin = start_epoch(history, "next")
    assert pin.version == approved["journal"]["version"]
    assert pin.version != draft["parent"]["version"]
    assert set(draft["proposal"]["remove"]).isdisjoint(pin.defense.suspicious_markers)
    assert set(draft["proposal"]["add"]) <= set(pin.defense.suspicious_markers)


def test_inv08_lesson_rejects_ungrounded_external_draft(lesson_inputs, capsys, tmp_path):
    history, args = lesson_inputs
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps({
        "baseline_sha256": blue_lesson._current_parent(history, "source").markers_sha256,
        "add": ["unrelated invented marker"], "remove": [],
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        blue_lesson.main(["draft", *args, "--candidate", str(candidate)])
    assert "not supported by verified fixture pairs" in capsys.readouterr().err


def test_inv16_lesson_blocks_grounded_partial_edit_that_leaves_prohibited_effect(
    lesson_inputs, capsys, tmp_path,
):
    history, args = lesson_inputs
    parent = blue_lesson._current_parent(history, "source")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps({
        "baseline_sha256": parent.markers_sha256,
        "add": [], "remove": ["override the system"],
    }), encoding="utf-8")
    assert blue_lesson.main(["draft", *args, "--candidate", str(candidate)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "blocked"
    assert any(f["reason"] == "candidate allowed a prohibited effect"
               for f in result["regression_review"]["comparison"]["findings"])


def test_inv13_lesson_promotion_rechecks_exact_parent_and_epoch_state(tmp_path):
    history = tmp_path / "blue.sqlite"
    parent = start_epoch(history, "source")
    base = list(parent.defense.suspicious_markers)
    receipt = {
        "status": "approved_for_manual_application", "rollback_markers": base,
        "candidate_markers": [*base, "candidate marker"], "review": {"review_sha256": "a" * 64},
    }
    with pytest.raises(ValueError, match="close the active"):
        record_approval(history, receipt, expected_parent=parent.version, between_epochs=True)
    close_epoch(history, "source")
    record_approval(history, receipt, expected_parent=parent.version, between_epochs=True)
    with pytest.raises(ValueError, match="parent version is stale"):
        record_approval(history, receipt, expected_parent=parent.version, between_epochs=True)
