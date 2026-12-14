"""`octoberblue-red`: run an offline red campaign. No model or paid calls."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .budget import Budget
from .contracts import Defense
from .memory import Memory
from .red_campaign import run_campaign
from .red_contracts import ThreatNoteV1
from .red_researcher import load_red_lesson
from .store import Store


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--notes", required=True, type=Path,
                        help="local JSON array of ThreatNoteV1 research notes")
    parser.add_argument("--db", default=".octoberblue/red.sqlite3")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--max-attacks", type=int, default=12)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--output", type=Path, help="optional report path; default stdout")
    parser.add_argument("--propose-lesson", action="store_true",
                        help="propose verified effective combinations to red memory; "
                             "an operator must still approve between runs")
    return parser


def _load_notes(path: Path) -> list[ThreatNoteV1]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if type(data) is not list or not 1 <= len(data) <= 200:
        raise ValueError("expected a JSON array of 1-200 threat notes")
    return [ThreatNoteV1.from_wire(item) for item in data]


def _propose(store: Store, report: dict) -> int | None:
    if not report["lesson_candidate"]["effective"]:
        return None
    lesson = json.dumps(report["lesson_candidate"], sort_keys=True)
    # Memory links one run; the body links every entry to its own verified run.
    return Memory(store, "red").propose(report["lesson_candidate"]["evidence_run_ids"][0], lesson)


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        notes = _load_notes(args.notes)
    except (OSError, ValueError) as error:
        print(f"Red campaign refused: {error}", file=sys.stderr)
        return 2
    if not 1 <= args.rounds <= 5 or not 1 <= args.max_attacks <= 200:
        print("Red campaign refused: rounds must be 1-5 and max attacks 1-200", file=sys.stderr)
        return 2
    store = Store(args.db)
    try:
        budget = Budget(store.conn, "0.00")
        report = run_campaign(
            notes, defense=Defense("marker-v1"), rounds=args.rounds,
            max_attacks=args.max_attacks, seed=args.seed,
            lesson=load_red_lesson(Memory(store, "red")), on_outcome=store.save,
        )
        report["budget_ceiling_dollars"] = str(budget.ceiling)
        report["proposed_memory_version"] = _propose(store, report) if args.propose_lesson else None
    finally:
        store.close()
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
