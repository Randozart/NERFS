# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the standalone mutation endpoint with the native store."""

import json
import tempfile
import unittest
from pathlib import Path

from workspace_native_mount import reply_for
from workspace_nodes import Storage, Views


class NativeMountTests(unittest.TestCase):
    """Check durable native replies and strict separation from proposal commands."""

    def test_graph_write_rejects_recreated_file_and_records_one_event(self):
        """Check name revision, receipt replay and commit delivery across transactions."""
        with tempfile.TemporaryDirectory() as directory:
            store = Storage(Path(directory) / "native.sqlite")
            store.create("initial", "note", b"before")
            initial = store.graph_snapshot("note")
            store.delete("delete", "note", 1)
            store.create("recreate", "note", b"recreated")
            views = Views(store.path)
            views.enable_commit_events()
            request = {
                "command": "graph_replace", "operation": "stale", "source": "note",
                "expected": 1, "revision": initial[2], "contents": "616263",
            }
            self.assertEqual(json.loads(reply_for(store, json.dumps(request).encode())),
                             {"error": "conflict"})
            current = store.graph_snapshot("note")
            request.update(operation="write", revision=current[2])
            packet = json.dumps(request).encode()
            expected = {"generation": 2, "revision": current[2] + 1}
            self.assertEqual(json.loads(reply_for(store, packet)), expected)
            self.assertEqual(json.loads(reply_for(store, packet)), expected)
            self.assertEqual(store.snapshot("note"), (2, b"abc"))
            self.assertEqual(len(views.commit_events()), 1)

    def test_native_mutation_and_generation_conflict(self):
        """Apply and replay a mutation without starting an approval broker."""
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "native.sqlite"
            store = Storage(database)
            mutation = {
                "command": "native_mutation", "kind": "create", "operation": "create",
                "source": "note", "expected": 0, "contents": "00ff",
            }
            packet = json.dumps(mutation).encode()
            self.assertEqual(json.loads(reply_for(store, packet)), {"generation": 1})
            reopened = Storage(database)
            self.assertEqual(json.loads(reply_for(reopened, packet)), {"generation": 1})
            self.assertEqual(reopened.snapshot("note"), (1, b"\x00\xff"))
            mutation["operation"] = "stale"
            self.assertEqual(json.loads(reply_for(store, json.dumps(mutation).encode())),
                             {"error": "conflict"})
            mutation["command"] = "node_propose"
            self.assertEqual(json.loads(reply_for(store, json.dumps(mutation).encode())),
                             {"error": "invalid"})
