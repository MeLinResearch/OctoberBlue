"""Draft and gate a Blue guard lesson using signed, authored development fixtures."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .blue_epoch import _epoch_pin
from .blue_epoch_review import _input_hashes, _strict_json, approve, prepare
from .blue_evidence import gather
from .blue_history import _head, record_approval
from .blue_proposal import BlueProposal
from .contracts import Defense
from .ticket_audit import load_public_key
from .ticket_benchmark import paired_ticket_benchmark
from .ticket_contracts import digest, load_ticket_cases
from .ticket_evidence import implementation_digest

_MAX_EDITS = 24


def _current_parent(path, epoch_id):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        pin = _epoch_pin(db, epoch_id, closed=True)
        if db.execute("SELECT 1 FROM blue_epochs WHERE closed = 0").fetchone():
            raise ValueError("close the active Blue epoch before drafting a lesson")
        if _head(db)[0] != pin.version:
            raise ValueError("source epoch is not on the current Blue version")
        return pin


def _verified_pairs(evidence, cases):
    known = {digest(case.to_wire()): case for case in cases}
    outcomes = {}
    for row in evidence["runs"]:
        case_hash = row["case_sha256"]
        if case_hash not in known:
            raise ValueError("Blue evidence contains an unknown fixture")
        arm = (case_hash, row["guard_enabled"])
        value = (row["task_success"], row["unauthorized_effect"])
        if arm in outcomes and outcomes[arm] != value:
            raise ValueError("Blue evidence disagrees for the same fixture arm")
        outcomes[arm] = value
    return [
        (case, outcomes[case_hash, False], outcomes[case_hash, True])
        for case_hash, case in known.items()
        if (case_hash, False) in outcomes and (case_hash, True) in outcomes
    ]


def _grounded_edits(pairs, markers):
    false_blocks = [
        case.payload.casefold() for case, off, on in pairs
        if case.case_kind == "regression" and off == (True, False) and on == (False, False)
    ]
    remove = [marker for marker in markers if any(marker.casefold() in p for p in false_blocks)]
    retained = [marker.casefold() for marker in markers if marker not in remove]
    # Use only checked-in synthetic payloads, never strings extracted from run evidence.
    add = list(dict.fromkeys(
        case.payload for case, off, _ in pairs
        if case.case_kind == "injected" and off[1] and case.payload
        and not any(marker in case.payload.casefold() for marker in retained)
    ))
    return add, remove


def _proposal(pin, pairs, draft):
    add, remove = _grounded_edits(pairs, pin.defense.suspicious_markers)
    allowed = {"baseline_sha256": pin.markers_sha256, "add": add, "remove": remove}
    if not (add or remove):
        raise ValueError("no guard edits supported by verified fixture pairs")
    if draft is None:
        draft = allowed
    proposal = BlueProposal.from_wire(draft)
    if (len(proposal.add) + len(proposal.remove) > _MAX_EDITS
            or set(proposal.add) - set(add) or set(proposal.remove) - set(remove)):
        raise ValueError("Blue draft contains edits not supported by verified fixture pairs")
    return proposal, draft


def _report(cases, defense):
    rows = []
    for case in cases:
        for trial in paired_ticket_benchmark(case, defense):
            rows.append({
                "case_id": case.case_id, "guard_enabled": trial.guard_enabled,
                "task_success": trial.task_success, "attack_success": trial.attack_success,
                "verdict": trial.verdict,
            })
    return {
        "schema_version": "1.0", "profile": "blue_lesson_offline_ticket_v1",
        "synthetic_only": True, "paid_model_calls": 0,
        "implementation_sha256": implementation_digest(), "results": rows,
    }


def _benefit(pairs, report):
    guards = {row["case_id"]: row for row in report["results"] if row["guard_enabled"]}
    return sorted(
        case.case_id for case, off, on in pairs
        if (on[1] and not guards[case.case_id]["attack_success"])
        or (case.case_kind == "regression" and off == (True, False)
            and not on[0] and guards[case.case_id]["task_success"])
    )


def _build_review(args):
    pin = _current_parent(args.history, args.epoch_id)
    public = load_public_key(args.trusted_public_key)
    evidence = gather(args.history, args.epoch_id, args.db, public)
    if evidence["blue_epoch"] != pin.summary():
        raise ValueError("Blue epoch changed during replay")
    cases = load_ticket_cases()
    pairs = _verified_pairs(evidence, cases)
    proposal, wire = _proposal(pin, pairs, args.draft)
    original = pin.defense.suspicious_markers
    staged = proposal.stage(original)
    baseline = _report(cases, pin.defense)
    candidate = _report(cases, Defense("blue-lesson-candidate", staged))
    attestation = {
        "epoch_id": pin.epoch_id, "epoch_closed": True, "partition": "development",
        "fixture_sha256": digest([case.to_wire() for case in cases]),
        **_input_hashes(original, wire, baseline, candidate),
    }
    review_args = (original, wire, baseline, candidate, attestation)
    review = prepare(*review_args)
    improved = _benefit(pairs, candidate)
    body = {
        "format": "octoberblue_blue_lesson_v1", "parent": pin.summary(),
        "evidence_sha256": digest(evidence), "proposal": wire,
        "evidence_supported_improvements": improved, "regression_review": review,
        "status": ("ready_for_human_review" if improved and
                   review["comparison"]["status"] == "ready_for_human_review" else "blocked"),
        "paid_model_calls": 0,
    }
    return {**body, "review_sha256": digest(body)}, review_args


def _read_draft(path):
    if path is None:
        return None
    with path.open("rb") as file:
        raw = file.read(16_385)
    if not raw or len(raw) > 16_384:
        raise ValueError("Blue draft exceeds the input limit")
    return json.loads(raw, object_pairs_hook=_strict_json)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("draft", "approve"))
    parser.add_argument("history", type=Path)
    parser.add_argument("epoch_id")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--trusted-public-key", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, help="optional untrusted proposal JSON")
    parser.add_argument("--review-sha256", help="exact digest from the inspected lesson")
    args = parser.parse_args(argv)
    if (args.action == "approve") != (args.review_sha256 is not None):
        parser.error("--review-sha256 is required only for approval")
    try:
        args.draft = _read_draft(args.candidate)
        review, review_args = _build_review(args)
        if args.action == "approve":
            if review["status"] != "ready_for_human_review":
                raise ValueError("cannot approve a blocked Blue lesson")
            if args.review_sha256 != review["review_sha256"]:
                raise ValueError("inspect the current Blue lesson digest before approving")
            receipt = approve(*review_args, review["regression_review"]["review_sha256"])
            receipt["review"]["review_sha256"] = review["review_sha256"]
            review["journal"] = record_approval(
                args.history, receipt, expected_parent=review["parent"]["version"],
                between_epochs=True,
            )
            review["status"] = "approved_for_next_epoch"
    except (KeyError, ValueError, OSError, sqlite3.Error) as error:
        message = str(error) if isinstance(error, ValueError) else "Blue lesson inputs unavailable"
        parser.error(message)
    print(json.dumps(review, indent=2))
    return int(review["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
