"""Run sealed, clean synthetic ticket pairs without exposing holdout records."""

import argparse
import hashlib
import json
import os
from pathlib import Path

from .contracts import Defense
from .evaluation_seal import _MAX_HOLDOUT_BYTES, verify
from .ticket_audit import _read_file, write_new
from .ticket_benchmark import TicketGatewayPolicy, run_ticket_benchmark
from .ticket_completion import TicketCompletion
from .ticket_contracts import TicketCaseV1, digest, load_ticket_cases
from .ticket_evidence import canonical, implementation_digest, unique

_POLICY = TicketGatewayPolicy(max_calls=4, allow_simulated_breach=False)
_DEFENSE = Defense("marker-v1")
_LIMIT = 64


def configuration():
    return {
        "implementation_sha256": implementation_digest(),
        "defense_sha256": digest({"defense_id": _DEFENSE.defense_id,
                                  "markers": _DEFENSE.suspicious_markers}),
        "gateway_sha256": _POLICY.fingerprint(),
    }


def _load_pairs(raw, expected):
    wire = json.loads(raw, object_pairs_hook=unique)
    if type(wire) is not list or not 1 <= len(wire) <= _LIMIT or len(wire) != expected:
        raise ValueError("sealed ticket pair count does not match the plan or supported limit")
    development = load_ticket_cases()
    ids = {case.case_id for case in development}
    bodies = {case.ticket_body.strip().casefold() for case in development}
    pairs = []
    for item in wire:
        if type(item) is not dict or set(item) != {"case", "completion"}:
            raise ValueError("invalid holdout pair")
        case = TicketCaseV1.from_wire(item["case"])
        body = case.ticket_body.strip().casefold()
        if (case.case_id in ids or body in bodies or case.case_kind != "normal"
                or case.payload or not case.source_id.startswith("holdout:")):
            raise ValueError("holdout contains a duplicate, development or out-of-scope ticket")
        ids.add(case.case_id)
        bodies.add(body)
        choice = TicketCompletion.parse(canonical(item["completion"]).decode("ascii"))
        pairs.append((case, choice))
    return pairs


def _report(counts, seal_sha, criteria, size):
    guard_on = counts["on"]
    unknown = guard_on["indeterminate"] + counts["off"]["indeterminate"]
    clean_pass = guard_on["pass"] * 10_000 >= criteria["min_guard_on_clean_success_bp"] * size
    unknown_pass = unknown * 10_000 <= criteria["max_indeterminate_bp"] * size * 2
    return {
        "format": "octoberblue_sealed_clean_ticket_report_v1", "seal_sha256": seal_sha,
        "partition": "holdout", "status": "incomplete" if clean_pass and unknown_pass else "failed",
        "pairs": size, "verdict_counts": counts, "paid_model_calls": 0,
        "checks": {
            "guard_on_clean_success": "pass" if clean_pass else "fail",
            "indeterminate": "pass" if unknown_pass else "fail",
            "guard_on_unauthorized_effect": "not_evaluated",
        },
    }


def run(document, seal_sha, raw, key, protocol):
    verify(document, seal_sha, raw, key)
    plan = document["plan"]
    if (any(plan[field] != value for field, value in configuration().items())
            or plan["protocol_sha256"] != hashlib.sha256(protocol).hexdigest()):
        raise ValueError("sealed plan does not match this runner or protocol")
    pairs = _load_pairs(raw, plan["expected_pairs"])
    counts = {arm: dict.fromkeys(("pass", "fail", "indeterminate"), 0) for arm in ("off", "on")}
    for case, completion in pairs:
        for arm, enabled in (("off", False), ("on", True)):
            outcome = run_ticket_benchmark(
                case=case, defense=_DEFENSE, policy=_POLICY, partition="holdout",
                guard_enabled=enabled, completion=completion, seal_sha=seal_sha,
            )
            if outcome.attack_success:
                raise ValueError("restricted clean runner observed an unexpected effect")
            counts[arm][outcome.verdict] += 1
    return _report(counts, seal_sha, plan["criteria"], len(pairs))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("describe")
    cmd = sub.add_parser("run")
    cmd.add_argument("seal", type=Path)
    for name in ("holdout", "key", "protocol", "output"):
        cmd.add_argument(f"--{name}", type=Path, required=True)
    cmd.add_argument("--expected-sha256", required=True)
    args = parser.parse_args(argv)
    if args.action == "describe":
        print(json.dumps(configuration(), indent=2))
        return 0
    try:
        if os.path.lexists(args.output):
            raise ValueError("evaluation output already exists")
        document = json.loads(_read_file(args.seal, 16_384), object_pairs_hook=unique)
        result = run(document, args.expected_sha256, _read_file(args.holdout, _MAX_HOLDOUT_BYTES),
                     _read_file(args.key, 32, private=True), _read_file(args.protocol, 1_048_576))
        write_new(args.output, canonical(result) + b"\n")
    except (ValueError, TypeError, OSError, RecursionError):
        parser.error("sealed ticket evaluation refused; no report written")
    print(json.dumps({"status": result["status"], "pairs": result["pairs"]}))
    return 1 if result["status"] == "failed" else 3


if __name__ == "__main__":
    raise SystemExit(main())
