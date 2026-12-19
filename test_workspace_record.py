# SPDX-License-Identifier: GPL-2.0-only
"""Check persistence and rollback at the synthetic record commit boundary."""

import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from workspace_record import (
    GenerationConflict,
    committed_generation,
    initialize,
    replace,
    snapshot,
)


class RecordTests(unittest.TestCase):
    """Open independent database connections to observe durable outcomes."""

    def setUp(self):
        """Create a fresh record per test."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "workspace.sqlite"
        initialize(self.path)

    def test_snapshot_matches_durable_generation(self):
        """Read a coherent generation and binary payload after replacement."""
        self.assertEqual(snapshot(self.path), (0, b""))
        payload = b"\0\xffdata"
        replace(self.path, "binary", 0, payload, lambda: True)
        self.assertEqual(snapshot(self.path), (1, payload))
        with self.assertRaises(GenerationConflict):
            replace(self.path, "old", 0, b"stale", lambda: True)
        self.assertEqual(snapshot(self.path), (1, payload))

    def test_denial_rolls_back_record_and_receipt(self):
        """A closed lease leaves the original generation writable."""
        decisions = iter((True, False))
        with self.assertRaises(PermissionError):
            replace(self.path, "lost", 0, b"first", lambda: next(decisions))
        self.assertIsNone(committed_generation(self.path, "lost"))
        self.assertEqual(replace(self.path, "next", 0, b"second", lambda: True), 1)

    def test_retry_after_commit(self):
        """Resolve a missing response even after another update."""
        replace(self.path, "first", 0, b"first", lambda: True)
        replace(self.path, "second", 1, b"second", lambda: True)
        self.assertEqual(committed_generation(self.path, "first"), 1)
        self.assertEqual(replace(self.path, "first", 0, b"first", lambda: True), 1)
        with self.assertRaises(ValueError):
            replace(self.path, "first", 0, b"changed", lambda: True)
        with self.assertRaises(ValueError):
            replace(self.path, "stale", 0, b"stale", lambda: True)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT generation, contents FROM record").fetchone(),
                             (2, b"second"))

    def test_process_exit_before_commit(self):
        """Recover after a child exits with updates still pending."""
        script = """
import os
import sys
from workspace_record import replace

decisions = iter((True, False))

def admit():
    if next(decisions):
        return True
    os._exit(23)

replace(sys.argv[1], "interrupted", 0, b"pending", admit)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.path)], check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 23)
        self.assertIsNone(committed_generation(self.path, "interrupted"))
        self.assertEqual(replace(self.path, "retry", 0, b"new", lambda: True), 1)
