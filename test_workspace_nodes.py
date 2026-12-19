# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Briev-owned multi-node storage policy and its SQLite adapter."""

import tempfile
import threading
import unittest
from pathlib import Path

import workspace_nodes as storage


class NodeStorageTests(unittest.TestCase):
    """Verify node transitions, receipts, bounds and concurrency."""

    def setUp(self):
        """Create a fresh node database per test."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "nodes.sqlite"
        self.store = storage.Storage(self.path)

    def test_create_list_snapshot_and_reopen(self):
        """Create two nodes, list them and preserve state across reopen."""
        self.assertIsNone(self.store.snapshot("alpha"))
        self.assertEqual(self.store.create("create-alpha", "alpha", b"hello"), 1)
        self.assertEqual(self.store.create("create-beta", "beta", b"1234"), 1)
        self.assertEqual(self.store.snapshot("alpha"), (1, b"hello"))
        self.assertEqual(
            self.store.list_nodes(),
            [("alpha", 1, 5), ("beta", 1, 4)],
        )
        self.assertEqual(self.store.receipt("create-alpha"), 1)
        self.assertIsNone(self.store.receipt("missing"))
        reopened = storage.Storage(self.path)
        self.assertEqual(reopened.snapshot("beta"), (1, b"1234"))
        self.assertEqual(reopened.receipt("create-alpha"), 1)
        with self.assertRaises(storage.GenerationConflict):
            self.store.create("create-conflict", "alpha", b"replacement")

    def test_replace_append_truncate_and_bounds(self):
        """Increment generations and reject stale or oversized mutations."""
        self.store.create("create-a", "a", b"ab")
        self.assertEqual(self.store.replace("replace-a", "a", 1, b"abc"), 2)
        self.assertEqual(self.store.append("append-a", "a", 2, b"de"), 3)
        self.assertEqual(self.store.truncate("truncate-a", "a", 3, 2), 4)
        self.assertEqual(self.store.snapshot("a"), (4, b"ab"))
        self.assertEqual(self.store.truncate("extend-a", "a", 4, 4), 5)
        self.assertEqual(self.store.snapshot("a"), (5, b"ab\x00\x00"))
        with self.assertRaises(storage.GenerationConflict):
            self.store.replace("stale-a", "a", 4, b"x")
        self.assertEqual(self.store.snapshot("a"), (5, b"ab\x00\x00"))
        self.assertIsNone(self.store.receipt("stale-a"))
        self.store.create("fill-big", "big", b"x" * storage.MAX_NODE_BYTES)
        with self.assertRaises(ValueError):
            self.store.append("overflow-big", "big", 1, b"y")
        self.assertIsNone(self.store.receipt("overflow-big"))
        self.assertEqual(
            self.store.snapshot("big"), (1, b"x" * storage.MAX_NODE_BYTES)
        )
        with self.assertRaises(ValueError):
            self.store.replace("too-big", "big", 1, b"x" * (storage.MAX_NODE_BYTES + 1))
        self.assertEqual(self.store.append("zero-append", "big", 1, b""), 2)
        self.assertEqual(
            self.store.snapshot("big"), (2, b"x" * storage.MAX_NODE_BYTES)
        )

    def test_rename_and_delete_atomicity(self):
        """Reject destination collisions and delete with generation checks."""
        self.store.create("create-a", "a", b"A")
        self.store.create("create-b", "b", b"B")
        with self.assertRaises(storage.GenerationConflict):
            self.store.rename("rename-collision", "a", 1, "b")
        self.assertEqual(self.store.snapshot("a"), (1, b"A"))
        self.assertEqual(self.store.snapshot("b"), (1, b"B"))
        self.assertIsNone(self.store.receipt("rename-collision"))
        self.assertEqual(self.store.rename("rename-a-c", "a", 1, "c"), 2)
        self.assertIsNone(self.store.snapshot("a"))
        self.assertEqual(self.store.snapshot("c"), (2, b"A"))
        self.assertEqual(self.store.receipt("rename-a-c"), 2)
        with self.assertRaises(ValueError):
            self.store.rename("rename-self", "c", 2, "c")
        with self.assertRaises(storage.GenerationConflict):
            self.store.delete("delete-stale", "c", 1)
        self.assertEqual(self.store.delete("delete-c", "c", 2), 0)
        self.assertIsNone(self.store.snapshot("c"))
        self.assertEqual(self.store.receipt("delete-c"), 0)
        reopened = storage.Storage(self.path)
        self.assertEqual(reopened.receipt("delete-c"), 0)
        self.assertEqual(self.store.create("recreate-c", "c", b"new"), 1)
        with self.assertRaises(storage.GenerationConflict):
            self.store.delete("delete-c-stale", "c", 2)
        self.assertEqual(self.store.snapshot("c"), (1, b"new"))
        self.assertEqual(self.store.delete("delete-c-recreated", "c", 1), 0)
        self.assertIsNone(self.store.snapshot("c"))

    def test_idempotent_replay_and_reused_operation_ids(self):
        """Return prior results for exact retries and reject changed payloads."""
        self.store.create("create-op", "a", b"x")
        self.store.replace("replace-op", "a", 1, b"y")
        self.assertEqual(self.store.create("create-op", "a", b"x"), 1)
        self.assertEqual(self.store.snapshot("a"), (2, b"y"))
        with self.assertRaises(ValueError):
            self.store.create("create-op", "a", b"different")
        with self.assertRaises(ValueError):
            self.store.create("create-op", "b", b"x")
        self.assertEqual(self.store.replace("replace-op", "a", 1, b"y"), 2)
        with self.assertRaises(ValueError):
            self.store.replace("replace-op", "a", 2, b"y")
        with self.assertRaises(ValueError):
            self.store.replace("replace-op", "a", 1, b"z")
        self.assertEqual(self.store.rename("rename-op", "a", 2, "b"), 3)
        self.assertEqual(self.store.rename("rename-op", "a", 2, "b"), 3)
        self.assertEqual(self.store.delete("delete-op", "b", 3), 0)
        self.assertEqual(self.store.delete("delete-op", "b", 3), 0)
        self.assertIsNone(self.store.snapshot("b"))

    def test_name_operation_and_type_validation(self):
        """Validate names, operations and types through Briev before storage."""
        for name in ("a", "a.txt", "naïve", "with space", "x" * 64):
            self.assertEqual(storage.validate_name(name), name)
        for name in ("", ".", "..", "a/b", "a\\b", "a\0b", "a\nb", "x" * 65):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    storage.validate_name(name)
        self.assertEqual(storage.validate_operation("é" * 128), "é" * 128)
        for operation in ("", "a" * 129):
            with self.subTest(operation=operation):
                with self.assertRaises(ValueError):
                    storage.validate_operation(operation)
        self.store.create("seed", "a", b"x")
        with self.assertRaises(TypeError):
            self.store.create("bad-content", "b", "not-bytes")
        with self.assertRaises(TypeError):
            self.store.create("none-content", "b", None)
        with self.assertRaises(TypeError):
            self.store.create(123, "b", b"x")
        with self.assertRaises(TypeError):
            self.store.replace("bool-expected", "a", True, b"x")
        with self.assertRaises(TypeError):
            self.store.rename("bad-rename-type", "a", 1, None)
        with self.assertRaises(ValueError):
            self.store.rename("empty-target", "a", 1, "")
        with self.assertRaises(ValueError):
            self.store.rename("slash-target", "a", 1, "b/c")
        with self.assertRaises(ValueError):
            self.store.truncate("negative-length", "a", 1, -1)
        with self.assertRaises(ValueError):
            self.store.truncate("long-length", "a", 1, storage.MAX_NODE_BYTES + 1)
        self.assertEqual(self.store.snapshot("a"), (1, b"x"))
        for operation in ("bad-content", "bool-expected", "bad-rename-type"):
            self.assertIsNone(self.store.receipt(operation))

    def test_concurrent_writers_serialize(self):
        """Allow exactly one of two competing expected-generation updates."""
        self.store.create("seed", "node", b"base")
        barrier = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()

        def worker(operation, payload):
            """Attempt one concurrent replacement with the same expectation."""
            barrier.wait()
            try:
                outcome = ("ok", operation, payload, self.store.replace(operation, "node", 1, payload))
            except storage.GenerationConflict:
                outcome = ("conflict", operation, payload, None)
            with lock:
                outcomes.append(outcome)

        threads = [
            threading.Thread(target=worker, args=("thread-a", b"A")),
            threading.Thread(target=worker, args=("thread-b", b"B")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        winners = [item for item in outcomes if item[0] == "ok"]
        conflicts = [item for item in outcomes if item[0] == "conflict"]
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(conflicts), 1)
        winner = winners[0]
        self.assertEqual(winner[3], 2)
        self.assertEqual(self.store.snapshot("node"), (2, winner[2]))
        self.assertEqual(self.store.receipt(winner[1]), 2)
        self.assertIsNone(self.store.receipt(conflicts[0][1]))


if __name__ == "__main__":
    unittest.main()
