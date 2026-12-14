"""Operator-owned epoch pins for the offline Blue ticket runner."""

import argparse
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from .blue_history import _append, _head, _history
from .blue_proposal import markers_digest
from .contracts import Defense


@dataclass(frozen=True)
class BlueEpoch:
    epoch_id: str
    version: int
    markers_sha256: str
    defense: Defense

    def summary(self):
        return {
            "epoch_id": self.epoch_id,
            "version": self.version,
            "markers_sha256": self.markers_sha256,
            "defense_id": self.defense.defense_id,
        }


def _check_id(epoch_id):
    if type(epoch_id) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", epoch_id):
        raise ValueError("invalid Blue epoch ID")


def _pin(epoch_id, version, digest, serialized):
    markers = json.loads(serialized)
    if type(markers) is not list or markers_digest(markers) != digest:
        raise ValueError("Blue epoch marker digest mismatch")
    return BlueEpoch(epoch_id, version, digest, Defense(f"blue-v{version}", tuple(markers)))


def _epoch_pin(conn, epoch_id, *, closed):
    row = conn.execute("""
        SELECT e.version, e.marker_sha256, v.markers, v.marker_sha256
        FROM blue_epochs e LEFT JOIN blue_versions v ON e.version = v.version
        WHERE e.epoch_id = ? AND e.closed = ?
    """, (epoch_id, int(closed))).fetchone()
    if row is None:
        state = "closed" if closed else "open"
        raise ValueError(f"requested Blue epoch is not {state}")
    version, digest, serialized, version_digest = row
    if digest != version_digest:
        raise ValueError("Blue epoch version digest mismatch")
    return _pin(epoch_id, version, digest, serialized)


def start_epoch(path, epoch_id):
    """Atomically select the latest recorded version; never reuse an epoch ID."""
    _check_id(epoch_id)
    with _history(path) as conn:
        if conn.execute("SELECT 1 FROM blue_epochs WHERE closed = 0").fetchone():
            raise ValueError("a Blue epoch is already open")
        if conn.execute("SELECT 1 FROM blue_epochs WHERE epoch_id = ?", (epoch_id,)).fetchone():
            raise ValueError("Blue epoch ID cannot be reused")
        if _head(conn) is None:
            _append(conn, "baseline", None, Defense("marker-v1").suspicious_markers)
        version, _, _, digest, serialized = _head(conn)
        pin = _pin(epoch_id, version, digest, serialized)
        conn.execute(
            "INSERT INTO blue_epochs (epoch_id, version, marker_sha256) VALUES (?, ?, ?)",
            (epoch_id, version, digest),
        )
        return pin


def load_epoch(path, epoch_id):
    """Capture the open epoch snapshot once, before a ticket batch is admitted."""
    _check_id(epoch_id)
    if not path.is_file():
        raise ValueError("Blue history does not exist")
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        return _epoch_pin(conn, epoch_id, closed=False)


def close_epoch(path, epoch_id):
    """Stop admitting new batches under this pin, without interrupting admitted work."""
    _check_id(epoch_id)
    if not path.is_file():
        raise ValueError("Blue history does not exist")
    with _history(path) as conn:
        pin = _epoch_pin(conn, epoch_id, closed=False)
        conn.execute("UPDATE blue_epochs SET closed = 1 WHERE epoch_id = ?", (epoch_id,))
        return pin


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "close"))
    parser.add_argument("history", type=Path)
    parser.add_argument("epoch_id")
    args = parser.parse_args(argv)
    try:
        change = start_epoch if args.action == "start" else close_epoch
        pin = change(args.history, args.epoch_id)
    except (ValueError, sqlite3.Error) as error:
        message = str(error) if isinstance(error, ValueError) else "Blue history unavailable"
        parser.error(message)
    print(json.dumps({**pin.summary(), "status": "open" if args.action == "start" else "closed"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
