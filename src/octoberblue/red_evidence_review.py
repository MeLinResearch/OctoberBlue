"""Read-only Red audit of completed, operator-verified development evidence."""

import argparse
import json
import sys
from pathlib import Path

_FIELDS = {"run_id", "partition", "verification"}
_VERIFICATION = {"verified", "inconclusive", "missing"}


def _check_row(row):
    if not isinstance(row, dict) or set(row) != _FIELDS:
        raise ValueError("only evidence IDs and verification metadata are allowed")
    if row["partition"] != "development":
        raise ValueError("only development evidence is eligible")
    run_id = row["run_id"]
    status = row["verification"]
    if (
        type(run_id) is not str or not (1 <= len(run_id) <= 128)
        or not run_id.isascii() or not all(c.isalnum() or c in "-_" for c in run_id)
        or type(status) is not str or status not in _VERIFICATION
    ):
        raise ValueError("invalid evidence ID or verification status")
    return run_id, status


def summarize(batch):
    """Summarize review coverage; never return content or propose Red changes."""
    if not isinstance(batch, dict) or set(batch) != {"epoch_closed", "runs"}:
        raise ValueError("expected a closed epoch and its evidence metadata")
    if batch["epoch_closed"] is not True:
        raise ValueError("review is only available after an epoch closes")
    if not isinstance(batch["runs"], list) or not batch["runs"]:
        raise ValueError("expected at least one reviewed result")
    counts = dict.fromkeys(sorted(_VERIFICATION), 0)
    seen = set()
    for row in batch["runs"]:
        run_id, status = _check_row(row)
        if run_id in seen:
            raise ValueError("duplicate run ID")
        seen.add(run_id)
        counts[status] += 1
    return {"side": "red", "total": len(seen), "verification_counts": counts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    args = parser.parse_args(argv)
    try:
        result = summarize(json.loads(args.batch.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        print(f"Evidence review refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
