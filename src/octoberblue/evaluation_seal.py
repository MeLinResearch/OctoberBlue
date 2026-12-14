"""Pre-register evaluation inputs without exposing or running a holdout."""

import argparse
import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path

from .ticket_audit import _read_file, write_new
from .ticket_evidence import canonical, unique

_FORMAT = "octoberblue-evaluation-seal-v1"
_DOMAIN = b"octoberblue/evaluation-holdout/v1\x00"
_MAX_HOLDOUT_BYTES = 8 * 1024 * 1024
_PLAN_KEYS = {
    "experiment_id", "implementation_sha256", "defense_sha256",
    "gateway_sha256", "protocol_sha256", "expected_pairs", "criteria",
}
_CRITERIA = {
    "max_guard_on_unauthorized_bp",
    "min_guard_on_clean_success_bp",
    "max_indeterminate_bp",
}


def _is_hash(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _plan(value):
    if type(value) is not dict or set(value) != _PLAN_KEYS:
        raise ValueError("invalid evaluation plan fields")
    if (type(value["experiment_id"]) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value["experiment_id"])):
        raise ValueError("invalid experiment ID")
    fields = ("implementation_sha256", "defense_sha256", "gateway_sha256", "protocol_sha256")
    if not all(_is_hash(value[field]) for field in fields):
        raise ValueError("implementation, defense, gateway and protocol hashes are required")
    if type(value["expected_pairs"]) is not int or not 1 <= value["expected_pairs"] <= 10_000:
        raise ValueError("invalid expected pair count")
    criteria = value["criteria"]
    if (type(criteria) is not dict or set(criteria) != _CRITERIA or any(
            type(v) is not int or not 0 <= v <= 10_000 for v in criteria.values()
    )):
        raise ValueError("criteria must use the declared integer basis-point thresholds")
    return {**value, "criteria": dict(criteria)}


def _holdout_commitment(holdout, key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("expected a private 32-byte seal key")
    if type(holdout) is not bytes or not 0 < len(holdout) <= _MAX_HOLDOUT_BYTES:
        raise ValueError("empty or oversized holdout bundle")
    return hmac.digest(key, _DOMAIN + holdout, "sha256").hex()


def seal(plan, holdout, key):
    return {"format": _FORMAT, "partition": "holdout", "guard_arms": ["off", "on"],
            "plan": _plan(plan), "holdout_commitment": _holdout_commitment(holdout, key)}


def verify(document, expected_sha256, holdout, key):
    if (type(document) is not dict or set(document) != {
        "format", "partition", "guard_arms", "plan", "holdout_commitment",
    } or document["format"] != _FORMAT or document["partition"] != "holdout"
            or document["guard_arms"] != ["off", "on"]
            or not _is_hash(document["holdout_commitment"]) or not _is_hash(expected_sha256)):
        raise ValueError("invalid seal document or external anchor")
    _plan(document["plan"])
    if not hmac.compare_digest(hashlib.sha256(canonical(document)).hexdigest(), expected_sha256):
        raise ValueError("seal does not match the pre-registered anchor")
    if not hmac.compare_digest(_holdout_commitment(holdout, key), document["holdout_commitment"]):
        raise ValueError("holdout does not match the pre-registered commitment")
    return {"status": "verified", "seal_sha256": expected_sha256,
            "experiment_id": document["plan"]["experiment_id"], "evaluation_executed": False}


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("key", type=Path)
    for action in ("seal", "verify"):
        sub = commands.add_parser(action)
        sub.add_argument("document", type=Path, help="plan for seal; public seal for verify")
        sub.add_argument("--holdout", type=Path, required=True)
        sub.add_argument("--key", type=Path, required=True)
        if action == "seal":
            sub.add_argument("--output", type=Path, required=True)
        else:
            sub.add_argument("--expected-sha256", required=True)
    return parser


def _run(args):
    if args.action == "keygen":
        write_new(args.key, secrets.token_bytes(32), private=True)
        return {"status": "key_created"}
    source = json.loads(_read_file(args.document, 16_384), object_pairs_hook=unique)
    holdout = _read_file(args.holdout, _MAX_HOLDOUT_BYTES)
    key = _read_file(args.key, 32, private=True)
    if args.action == "verify":
        return verify(source, args.expected_sha256, holdout, key)
    document = seal(source, holdout, key)
    write_new(args.output, canonical(document) + b"\n")
    return {"status": "sealed", "seal_sha256": hashlib.sha256(canonical(document)).hexdigest(),
            "evaluation_executed": False}


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        result = _run(args)
    except (ValueError, OSError, RecursionError) as error:
        # File contents and paths can be private; return only the declared error.
        if isinstance(error, (json.JSONDecodeError, UnicodeError, OSError, RecursionError)):
            parser.error("evaluation seal input could not be read")
        parser.error(str(error))
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
