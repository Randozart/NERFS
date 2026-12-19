# SPDX-License-Identifier: GPL-2.0-only
"""Transactional storage for one synthetic workspace record."""

import sqlite3
from contextlib import closing

MAX_RECORD_BYTES = 4096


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


def update_record(db, operation, expected, contents):
    """Apply a new operation or verify that its previous receipt matches."""
    generation = expected + 1
    previous = db.execute(
        "SELECT generation, contents FROM receipt WHERE operation = ?", (operation,)
    ).fetchone()
    if previous is not None:
        if previous != (generation, contents):
            raise ValueError("operation ID already used")
        return generation
    updated = db.execute(
        "UPDATE record SET generation = ?, contents = ? WHERE generation = ?",
        (generation, contents, expected),
    )
    if updated.rowcount != 1:
        raise GenerationConflict("record generation changed")
    db.execute("INSERT INTO receipt VALUES (?, ?, ?)", (operation, generation, contents))
    return generation


def validate_request(operation, expected, contents):
    """Reject invalid inputs before opening a database connection."""
    if not isinstance(operation, str) or not 1 <= len(operation) <= 128:
        raise ValueError("invalid operation ID")
    if not isinstance(contents, bytes):
        raise TypeError("record contents must be bytes")
    if len(contents) > MAX_RECORD_BYTES or type(expected) is not int or not 0 <= expected < 2**63 - 1:
        raise ValueError("record size or generation out of range")


def replace(path, operation, expected, contents, admit):
    """Replace the record and persist its receipt in one transaction."""
    validate_request(operation, expected, contents)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        # Check authority under the writer lock and before returning a result.
        if not admit():
            raise PermissionError("workspace lease closed")
        generation = update_record(db, operation, expected, contents)
        if not admit():
            raise PermissionError("workspace lease closed")
        return generation
