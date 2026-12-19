# SPDX-License-Identifier: GPL-2.0-only
"""Transactional SQLite adapter for Briev-owned synthetic record policy."""

import sqlite3
from contextlib import closing

import workspace_policy as policy

MAX_RECORD_BYTES = policy.record_max_bytes()


class GenerationConflict(ValueError):
    """The record has changed since the caller took its snapshot."""


def initialize(path):
    """Create the record and receipt tables in a caller-owned database."""
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            """
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS record (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                generation INTEGER NOT NULL,
                contents BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS receipt (
                operation TEXT PRIMARY KEY NOT NULL,
                generation INTEGER NOT NULL,
                contents BLOB NOT NULL
            );
            INSERT OR IGNORE INTO record VALUES (1, 0, X'');
            COMMIT;
            """
        )


def snapshot(path):
    """Read the fixed synthetic record and generation from one SQLite row."""
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT generation, contents FROM record WHERE id = 1").fetchone()


def committed_generation(path, operation):
    """Resolve a previous commit without repeating it."""
    with closing(sqlite3.connect(path)) as db:
        row = db.execute(
            "SELECT generation FROM receipt WHERE operation = ?", (operation,)
        ).fetchone()
    return row[0] if row is not None else None


def validate_request(operation, expected, contents):
    """Translate host value types, then let Briev validate the record request."""
    if not isinstance(operation, str):
        raise ValueError("invalid operation ID")
    if not isinstance(contents, bytes):
        raise TypeError("record contents must be bytes")
    if type(expected) is not int:
        raise ValueError("record size or generation out of range")
    accepted = policy.record_validate(
        policy.encode_operation(operation), expected, policy.encode_payload(contents)
    )
    if accepted != 1:
        raise ValueError("record size or generation out of range")


def require_admission(admit):
    """Enforce one caller-supplied storage admission boundary."""
    if not admit():
        raise PermissionError("workspace lease closed")


def record_facts(db, operation):
    """Read current generation and optional receipt facts for Briev."""
    record = db.execute("SELECT generation FROM record WHERE id = 1").fetchone()
    current = record[0] if record is not None else -1
    receipt = db.execute(
        "SELECT generation, contents FROM receipt WHERE operation = ?", (operation,)
    ).fetchone()
    if receipt is None:
        return current, -1, b""
    return current, receipt[0], policy.encode_payload(bytes(receipt[1]))


def raise_decision_error(decision):
    """Translate a Briev decision into the storage adapter's exception contract."""
    if decision == -1:
        raise GenerationConflict("record generation changed")
    if decision == -2:
        raise ValueError("operation ID already used")
    if decision == -3:
        raise ValueError("invalid record request")
    if decision not in (0, 1):
        raise ValueError("unexpected record decision")


def apply_update(db, operation, expected, generation, contents):
    """Write one Briev-authorized update and receipt inside the transaction."""
    updated = db.execute(
        "UPDATE record SET generation = ?, contents = ? "
        "WHERE id = 1 AND generation = ?",
        (generation, contents, expected),
    )
    if updated.rowcount != 1:
        raise GenerationConflict("record generation changed")
    db.execute(
        "INSERT INTO receipt VALUES (?, ?, ?)",
        (operation, generation, contents),
    )


def replace(path, operation, expected, contents, admit):
    """Apply the Briev record decision inside one serialized SQLite transaction."""
    validate_request(operation, expected, contents)
    payload_hex = policy.encode_payload(contents)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        # Check authority under the writer lock and again before returning.
        require_admission(admit)
        current, receipt_generation, receipt_payload = record_facts(db, operation)
        decision = policy.record_decide(
            expected, payload_hex, current, receipt_generation, receipt_payload
        )
        raise_decision_error(decision)
        generation = policy.record_next(expected)
        if decision == 0:
            apply_update(db, operation, expected, generation, contents)
        require_admission(admit)
        return generation
