"""Prepare or approve a frozen offline Blue review; never activate a guard."""

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from copy import deepcopy
from pathlib import Path

from .blue_history import record_approval, rollback
from .blue_proposal import BlueProposal, markers_digest
from .guard_review import compare_reports


def _digest(value):
    wire = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(wire.encode("ascii")).hexdigest()


def _valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _report(document):
    if not isinstance(document, dict) or not isinstance(document.get("report", document), dict):
        raise ValueError("expected a report object")
    return document.get("report", document)


def _check_evidence(attestation, baseline, candidate, original, staged):
    fields = {"epoch_id", "epoch_closed", "partition", "fixture_sha256", "baseline", "candidate"}
    if not isinstance(attestation, dict) or set(attestation) != fields:
        raise ValueError("expected operator evidence attestation")
    epoch = attestation["epoch_id"]
    if (
        not isinstance(epoch, str)
        or re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", epoch) is None
        or attestation["epoch_closed"] is not True
        or attestation["partition"] != "development"
        or not _valid_sha(attestation["fixture_sha256"])
    ):
        raise ValueError("expected a closed development epoch and frozen fixture digest")
    for label, document, markers in (
        ("baseline", baseline, original), ("candidate", candidate, staged)
    ):
        reference = {"report_sha256": _digest(document), "markers_sha256": markers_digest(markers)}
        if attestation[label] != reference:
            raise ValueError(f"{label} report or marker digest does not match attestation")


def prepare(original, proposal, baseline, candidate, attestation):
    staged = BlueProposal.from_wire(proposal).stage(original)
    _check_evidence(attestation, baseline, candidate, original, staged)
    outcome = compare_reports(_report(baseline), _report(candidate))
    review = {
        "schema_version": "1.0",
        "side": "blue",
        "operator_attestation": deepcopy(attestation),
        "proposal_sha256": _digest(proposal),
        "comparison": outcome,
    }
    return {"review_sha256": _digest(review), **review}


def approve(original, proposal, baseline, candidate, attestation, expected_review):
    """Recompute and approve exactly one eligible review; output a detached receipt."""
    review = prepare(original, proposal, baseline, candidate, attestation)
    if expected_review != review["review_sha256"]:
        raise ValueError("review digest changed; inspect review again before approving")
    if review["comparison"]["status"] != "ready_for_human_review":
        raise ValueError("cannot approve a blocked review")
    staged = BlueProposal.from_wire(proposal).stage(original)
    return {
        "status": "approved_for_manual_application",
        "review": review,
        "candidate_markers": list(staged),
        "rollback_markers": list(original),
        "active_policy_changed": False,
    }


def _input_hashes(original, proposal, baseline, candidate):
    staged = BlueProposal.from_wire(proposal).stage(original)
    return {
        label: {"report_sha256": _digest(document), "markers_sha256": markers_digest(markers)}
        for label, document, markers in (
            ("baseline", baseline, original), ("candidate", candidate, staged)
        )
    }


def _strict_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_strict_json)


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("hashes", "prepare", "approve"):
        cmd = commands.add_parser(name)
        for field in ("original", "proposal", "baseline_report", "candidate_report"):
            cmd.add_argument(field, type=Path)
        if name != "hashes":
            cmd.add_argument("attestation", type=Path)
        if name == "approve":
            cmd.add_argument("--review-sha256", required=True)
            cmd.add_argument("--journal", type=Path)
    cmd = commands.add_parser("rollback")
    cmd.add_argument("journal", type=Path)
    cmd.add_argument("--expected-version", type=int, required=True)
    return parser


def _run(args):
    if args.command == "rollback":
        return rollback(args.journal, args.expected_version)
    common = tuple(_read(path) for path in (
        args.original, args.proposal, args.baseline_report, args.candidate_report
    ))
    if args.command == "hashes":
        return _input_hashes(*common)
    if args.command == "prepare":
        return prepare(*common, _read(args.attestation))
    result = approve(*common, _read(args.attestation), args.review_sha256)
    if args.journal is not None:
        result["journal"] = record_approval(args.journal, result)
    return result


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        result = _run(args)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Blue epoch review refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return int(args.command == "prepare" and result["comparison"]["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
