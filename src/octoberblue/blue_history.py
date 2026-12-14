"""Host-owned version history and offline Blue epoch pin storage."""

import json
import sqlite3
from contextlib import closing, contextmanager

from .blue_proposal import markers_digest


@contextmanager
def _history(path):
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        if tables - {"blue_versions", "blue_epochs", "blue_evidence_runs"}:
            raise ValueError("expected a dedicated Blue history database")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blue_versions (
                version INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                parent INTEGER REFERENCES blue_versions(version),
                marker_sha256 TEXT NOT NULL,
                markers TEXT NOT NULL,
                review_sha256 TEXT UNIQUE
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blue_epochs (
                epoch_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL REFERENCES blue_versions(version),
                marker_sha256 TEXT NOT NULL,
                closed INTEGER NOT NULL DEFAULT 0 CHECK (closed IN (0, 1))
            )
            """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blue_evidence_runs (
                run_id TEXT PRIMARY KEY,
                epoch_id TEXT NOT NULL REFERENCES blue_epochs(epoch_id),
                manifest_sha256 TEXT NOT NULL,
                key_id TEXT NOT NULL
            )
        """)
        yield conn


def _head(conn):
    return conn.execute("""
        SELECT version, kind, parent, marker_sha256, markers FROM blue_versions
        ORDER BY version DESC LIMIT 1
    """).fetchone()


def _append(conn, kind, parent, markers, review=None):
    digest = markers_digest(markers)
    row = conn.execute("""
        INSERT INTO blue_versions (kind, parent, marker_sha256, markers, review_sha256)
        VALUES (?, ?, ?, ?, ?)
    """, (kind, parent, digest, json.dumps(markers), review))
    return {
        "version": row.lastrowid,
        "parent_version": parent,
        "kind": kind,
        "markers_sha256": digest,
        "active_policy_changed": False,
    }


def record_approval(path, receipt, *, expected_parent=None, between_epochs=False):
    """Record an approval freshly recomputed by the trusted offline review CLI."""
    original, candidate = receipt["rollback_markers"], receipt["candidate_markers"]
    review = receipt["review"]
    if receipt["status"] != "approved_for_manual_application":
        raise ValueError("expected a successful approval receipt")
    with _history(path) as conn:
        head = _head(conn)
        if expected_parent is not None and (head is None or head[0] != expected_parent):
            raise ValueError("approval parent version is stale")
        if between_epochs and conn.execute(
            "SELECT 1 FROM blue_epochs WHERE closed = 0"
        ).fetchone():
            raise ValueError("close the active Blue epoch before approval")
        if head is None:
            initial = _append(conn, "baseline", None, original)
            head_version = initial["version"]
        else:
            head_version, _, _, digest, _ = head
            if digest != markers_digest(original):
                raise ValueError("approval baseline is stale for this Blue history")
        return _append(conn, "approval", head_version, candidate, review["review_sha256"])


def rollback(path, expected_version):
    """Restore the previous recorded markers in a new offline history version."""
    if not path.is_file():
        raise ValueError("Blue history does not exist")
    with _history(path) as conn:
        head = _head(conn)
        if head is None or head[0] != expected_version or head[1] != "approval":
            raise ValueError("rollback requires the expected current approval version")
        previous = conn.execute(
            "SELECT markers FROM blue_versions WHERE version=?", (head[2],)
        ).fetchone()
        if previous is None:
            raise ValueError("missing rollback markers")
        markers = json.loads(previous[0])
        return {**_append(conn, "rollback", head[0], markers), "restored_markers": markers}
