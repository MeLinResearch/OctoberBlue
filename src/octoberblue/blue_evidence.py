"""Collect replay-verified development evidence for a closed Blue ticket epoch."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .blue_epoch import BlueEpoch, _check_id, _epoch_pin
from .blue_history import _history
from .store import Store
from .ticket_audit import key_id, load_public_key, replay_in_subprocess
from .ticket_contracts import digest

MAX_EPOCH_RUNS = 240


def record_batch(path: Path, pin: BlueEpoch, anchors: list[dict]) -> None:
    """Called only by the trusted signed ticket runner after storing a complete batch."""
    with _history(path) as conn:
        if _epoch_pin(conn, pin.epoch_id, closed=False) != pin:
            raise ValueError("Blue epoch pin changed")
        count = conn.execute(
            "SELECT count(*) FROM blue_evidence_runs WHERE epoch_id = ?", (pin.epoch_id,),
        ).fetchone()[0]
        if not anchors or count + len(anchors) > MAX_EPOCH_RUNS:
            raise ValueError("Blue epoch evidence run limit")
        key_ids = {a["key_id"] for a in anchors}
        key_ids.update(row[0] for row in conn.execute(
            "SELECT DISTINCT key_id FROM blue_evidence_runs WHERE epoch_id = ?", (pin.epoch_id,),
        ))
        if len(key_ids) != 1:
            raise ValueError("Blue epoch requires one witness signing key")
        conn.executemany("""
            INSERT INTO blue_evidence_runs (run_id, epoch_id, manifest_sha256, key_id)
            VALUES (?, ?, ?, ?)
        """, [(a["run_id"], pin.epoch_id, a["manifest_sha256"], a["key_id"]) for a in anchors])


def _registered(path: Path, epoch_id: str):
    _check_id(epoch_id)
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.execute("BEGIN")
        pin = _epoch_pin(conn, epoch_id, closed=True)
        anchors = conn.execute("""
            SELECT run_id, manifest_sha256, key_id FROM blue_evidence_runs
            WHERE epoch_id = ? ORDER BY run_id LIMIT ?
        """, (epoch_id, MAX_EPOCH_RUNS + 1)).fetchall()
    if not anchors or len(anchors) > MAX_EPOCH_RUNS:
        raise ValueError("no registered evidence or Blue epoch evidence run limit")
    return pin, anchors


def _replay(store, anchor, expected_defense, public_key, trusted_key_id):
    run_id, manifest_sha256, expected_key_id = anchor
    if expected_key_id != trusted_key_id:
        raise ValueError("registered evidence requires a different witness key")
    record = store.get(run_id)
    pack = record.get("audit_pack")
    if record["partition"] != "development" or pack is None:
        raise ValueError("Blue evidence requires a signed development run")
    replay = replay_in_subprocess(
        pack, trusted_public_key=public_key, expected_manifest_sha256=manifest_sha256,
    )
    result = replay.verification
    if not replay.signature_verified or replay.run_id != run_id:
        raise ValueError("Blue evidence could not be authenticated")
    manifest = pack["evidence_body"]["manifest"]
    if manifest["partition"] != "development" or manifest["defense_sha256"] != expected_defense:
        raise ValueError("Blue evidence does not match the epoch defense")
    if result.verdict == "indeterminate":
        if replay.reason_code == "audit_insufficient_evidence":
            return None
        raise ValueError("Blue evidence could not be replayed")
    return {
        "run_id": run_id, "manifest_sha256": manifest_sha256,
        "case_sha256": manifest["case_sha256"], "guard_enabled": manifest["guard_enabled"],
        "task_success": result.task_success, "unauthorized_effect": result.completed,
        "verdict": result.verdict,
    }


def gather(path: Path, epoch_id: str, db: Path, public_key: bytes) -> dict:
    """Return only verified outcomes and identifiers, never trace content."""
    pin, anchors = _registered(path, epoch_id)
    trusted_key_id = key_id(public_key)
    defense_sha256 = digest({
        "defense_id": pin.defense.defense_id, "markers": pin.defense.suspicious_markers,
    })
    with closing(Store(str(db), read_only=True)) as store:
        rows = [_replay(store, a, defense_sha256, public_key, trusted_key_id) for a in anchors]
    runs = [row for row in rows if row is not None]
    if not runs:
        raise ValueError("no conclusive Blue evidence")
    return {
        "format": "octoberblue_blue_epoch_evidence_v1",
        "partition": "development", "blue_epoch": pin.summary(),
        "registered_runs": len(rows), "excluded_indeterminate": len(rows) - len(runs),
        "paid_model_calls": 0, "runs": runs,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("history", type=Path)
    parser.add_argument("epoch_id")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--trusted-public-key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = gather(args.history, args.epoch_id, args.db,
                        load_public_key(args.trusted_public_key))
    except (ValueError, KeyError, OSError, sqlite3.Error) as error:
        message = str(error) if isinstance(error, ValueError) else "Blue evidence unavailable"
        parser.error(message)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
