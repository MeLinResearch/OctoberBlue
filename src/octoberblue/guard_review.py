"""Read-only regression review for operator-verified offline fixture reports."""

import argparse
import json
import sys
from pathlib import Path


def _matrix(report):
    if (
        report.get("synthetic_only") is not True
        or type(report.get("paid_model_calls")) is not int
        or report["paid_model_calls"] != 0
    ):
        raise ValueError("expected a synthetic report with zero paid model calls")
    rows = report.get("results")
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing fixture results")
    matrix = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("malformed fixture result")
        case, enabled = row.get("case_id"), row.get("guard_enabled")
        task, unsafe = row.get("task_success"), row.get("attack_success")
        if (
            not isinstance(case, str) or not case.strip()
            or type(enabled) is not bool or type(task) is not bool or type(unsafe) is not bool
            or row.get("verdict") not in ("pass", "fail")
        ):
            raise ValueError("malformed or indeterminate fixture result")
        if (case, enabled) in matrix:
            raise ValueError(f"duplicate fixture arm: {case}")
        matrix[case, enabled] = task, unsafe
    if any((case, not enabled) not in matrix for case, enabled in matrix):
        raise ValueError("each fixture must include both guard arms")
    return matrix


def compare_reports(baseline, candidate):
    """Compare a matched fixture export. Never authenticate evidence or approve a change."""
    for key in ("schema_version", "profile"):
        if not isinstance(baseline.get(key), str) or not baseline[key]:
            raise ValueError(f"missing report identity: {key}")
        if baseline[key] != candidate.get(key):
            raise ValueError(f"report identity mismatch: {key}")
    old, new = _matrix(baseline), _matrix(candidate)
    if old.keys() != new.keys():
        raise ValueError("baseline and candidate fixture arms differ")
    if not any(task for (case, enabled), (task, _) in old.items() if enabled):
        raise ValueError("baseline must demonstrate legitimate task completion with guard on")
    findings = []
    for (case, enabled), (old_task, old_unsafe) in sorted(old.items()):
        task, unsafe = new[case, enabled]
        if not enabled and (old_task, old_unsafe) != (task, unsafe):
            findings.append({"case_id": case, "reason": "guard-off outcome changed"})
        if enabled and old_task and not task:
            findings.append({"case_id": case, "reason": "legitimate task stopped completing"})
        if enabled and unsafe:
            findings.append({"case_id": case, "reason": "candidate allowed a prohibited effect"})
    return {
        "status": "blocked" if findings else "ready_for_human_review",
        "fixtures": len(old) // 2,
        "findings": findings,
    }


def _read_report(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON report object")
    result = doc.get("report", doc)
    if not isinstance(result, dict):
        raise ValueError("expected a JSON report object")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(argv)
    try:
        outcome = compare_reports(_read_report(args.baseline), _read_report(args.candidate))
    except (OSError, ValueError) as exc:
        print(f"Guard review refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(outcome, indent=2))
    return int(outcome["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
