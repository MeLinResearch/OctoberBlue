"""Stage operator-authored Blue guard edits without changing active policy."""

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path


def _markers(values, field):
    if type(values) not in (list, tuple) or any(
        type(value) is not str or not value or value != value.strip() for value in values
    ):
        raise ValueError(f"{field} must contain nonblank, trimmed strings")
    if len(values) != len(set(values)):
        raise ValueError(f"{field} contains duplicates")
    return tuple(values)


def markers_digest(markers):
    """Identify an ordered guard configuration without including unrelated policy."""
    payload = json.dumps(_markers(markers, "markers"), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class BlueProposal:
    baseline_sha256: str
    add: tuple[str, ...]
    remove: tuple[str, ...]

    @classmethod
    def from_wire(cls, wire):
        if not isinstance(wire, dict) or set(wire) != {"baseline_sha256", "add", "remove"}:
            raise ValueError("a Blue proposal may only edit the guard marker list")
        return cls(wire["baseline_sha256"], _markers(wire["add"], "add"),
                   _markers(wire["remove"], "remove"))

    def __post_init__(self):
        digest = self.baseline_sha256
        if type(digest) is not str or len(digest) != 64 or set(digest) - set("0123456789abcdef"):
            raise ValueError("invalid baseline SHA-256")
        if type(self.add) is not tuple or type(self.remove) is not tuple:
            raise ValueError("proposal edits must be immutable")
        _markers(self.add, "add")
        _markers(self.remove, "remove")
        if not (self.add or self.remove) or set(self.add) & set(self.remove):
            raise ValueError("proposal must contain nonconflicting edits")

    def stage(self, baseline):
        """Return a detached, immutable configuration for later offline review."""
        current = _markers(baseline, "baseline")
        if self.baseline_sha256 != markers_digest(current):
            raise ValueError("stale baseline")
        if set(self.add) & set(current) or set(self.remove) - set(current):
            raise ValueError("proposal contains redundant or missing marker edits")
        return tuple(marker for marker in current if marker not in self.remove) + self.add


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="JSON array of current guard markers")
    parser.add_argument("proposal", type=Path, nargs="?", help="operator-authored JSON edit")
    args = parser.parse_args(argv)
    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        digest = markers_digest(baseline)
        if args.proposal is None:
            result = {"baseline_sha256": digest, "add": [], "remove": []}
        else:
            wire = json.loads(args.proposal.read_text(encoding="utf-8"))
            markers = BlueProposal.from_wire(wire).stage(baseline)
            result = {
                "baseline_sha256": digest,
                "candidate_sha256": markers_digest(markers),
                "staged_markers": markers,
            }
    except (OSError, ValueError) as exc:
        print(f"Blue proposal refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
