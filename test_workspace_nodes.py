# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Briev-owned multi-node storage policy and its SQLite adapter."""

import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import workspace_nodes as storage
from workspace_nodes_console import export_history, export_view


class TreeHistoryTests(unittest.TestCase):
    """Verify nested snapshots and structural three-way merge."""

    def setUp(self):
        """Create a native tree with a file and an empty directory."""
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = storage.Storage(self.directory / "parent.db")
        self.views = storage.Views(self.store.path)
        self.change(self.store, storage.MKDIR, "project")
        self.change(self.store, storage.MKDIR, "project/empty")
        self.change(self.store, storage.CREATE, "project/note")

    def change(self, store, kind, path, target=None):
        """Issue a namespace operation with a fresh receipt ID."""
        self.sequence = getattr(self, "sequence", 0) + 1
        store.graph_namespace(str(self.sequence), storage.NamespaceRequest(kind, path, target, False))

    def test_snapshot_restore_keeps_empty_directories(self):
        """Restore paths and exact bytes while retaining the previous tree."""
        self.views.save_view("original", export_view(self.views))
        self.change(self.store, storage.RENAME, "project", "elsewhere")
        self.assertEqual(self.views.restore("original", "before-restore"), 6)
        self.assertEqual(json.loads(export_view(self.views)), [
            ["/project"], ["/project/empty"], ["/project/note", "hex", ""],
        ])
        self.assertEqual(json.loads(self.views.saved_view("before-restore")), [
            ["/elsewhere"], ["/elsewhere/empty"], ["/elsewhere/note", "hex", ""],
        ])
        self.assertIn(["/history/original/project/empty"], json.loads(export_history(self.views)))

    def test_merge_independent_changes_then_reject_orphan(self):
        """Disjoint children merge while directory deletion conflicts with a new child."""
        branch_path = self.directory / "branch.db"
        self.views.fork(branch_path)
        branch = storage.Storage(branch_path)
        self.change(branch, storage.CREATE, "project/branch")
        self.change(self.store, storage.CREATE, "project/parent")
        self.assertEqual(self.views.merge(branch_path), 1)
        self.assertEqual(self.views.merge(branch_path), 0)
        self.change(branch, storage.RMDIR, "project/empty")
        self.change(self.store, storage.CREATE, "project/empty/added")
        previous = export_view(self.views)
        with self.assertRaisesRegex(storage.GenerationConflict, "missing directory"):
            self.views.merge(branch_path)
        self.assertEqual(export_view(self.views), previous)


class SparseBranchTests(unittest.TestCase):
    """Verify inherited visibility and on-disk overlay behavior."""

    def setUp(self):
        """Create a source database and an independent fork."""
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = storage.Storage(directory / "source.db")
        self.views = storage.Views(self.source.path)
        self.path = directory / "branch.db"
        self.source.create("a", "a", b"alpha")
        self.source.create("b", "b", b"beta")
        self.views.fork(self.path)
        self.branch = storage.Storage(self.path)

    def test_only_changed_files_copy_up(self):
        """Retain one baseline copy and persist only changed overlay bytes."""
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM node").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM node_branch_base").fetchone(), (2,))
        self.source.replace("source-edit", "a", 1, b"elsewhere")
        self.assertEqual(self.branch.list_nodes(), [("a", 1, 5), ("b", 1, 4)])
        self.branch.append("append", "a", 1, b"!")
        self.branch.rename("rename", "b", 1, "c")
        self.branch.create("recreate", "b", b"new")
        self.branch.delete("remove", "b", 1)
        reopened = storage.Storage(self.path)
        self.assertEqual(reopened.snapshot("a"), (2, b"alpha!"))
        self.assertEqual(reopened.snapshot("c"), (2, b"beta"))
        self.assertIsNone(reopened.snapshot("b"))
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT name FROM node ORDER BY name").fetchall(),
                             [("a",), ("c",)])
            self.assertEqual(db.execute("SELECT name FROM node_tombstone").fetchall(), [("b",)])

    def test_fork_of_fork_uses_its_visible_snapshot(self):
        """Export and inherit the modified projection, including its deletions."""
        self.branch.delete("remove", "b", 1)
        self.branch.replace("edit", "a", 1, b"changed")
        child = self.path.with_name("child.db")
        storage.Views(self.path).fork(child)
        self.assertEqual(storage.Storage(child).snapshot("a"), (1, b"changed"))
        self.assertIsNone(storage.Storage(child).snapshot("b"))
        self.assertEqual(json.loads(export_view(storage.Views(child))),
                         [["/a", "hex", "6368616e676564"]])

    def test_legacy_branch_keeps_deleted_names_hidden(self):
        """Reopen and merge a branch originally stored as a complete mutable copy."""
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO node SELECT name, 1, contents FROM node_branch_base")
            db.execute("DELETE FROM node_sparse_branch")
            db.execute("DELETE FROM node WHERE name = 'b'")
            db.execute("DROP VIEW node_visible")
        self.assertEqual(self.views.merge(self.path), 1)
        self.assertIsNone(storage.Storage(self.path).snapshot("b"))
        self.assertIsNone(self.source.snapshot("b"))


class CommitRuleTests(unittest.TestCase):
    """Verify durable commit selection independently of storage transitions."""

    def setUp(self):
        """Create a fresh node database."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "nodes.sqlite"
        self.store = storage.Storage(self.path)
        self.views = storage.Views(self.path)

    def test_commit_rules_match_rename_and_preserve_pending_events(self):
        """Filter commits across reopen and deduplicate overlapping rules."""
        self.views.enable_commit_events()
        self.views.set_commit_rules([[storage.RENAME, "report"], [0, "report"]])
        self.store.create("first", "draft", b"payload")
        self.store.create("unrelated", "scratch", b"payload")
        self.store.rename("unrelated-rename", "scratch", 1, "other")
        self.assertEqual(self.views.commit_events(), [])
        self.store.rename("rename", "draft", 1, "report")
        self.store.rename("rename", "draft", 1, "report")
        reopened = storage.Views(self.path)
        ((_, operation, kind, _, source, target),) = reopened.commit_events()
        self.assertEqual((operation, kind, source, target),
                         ("rename", storage.RENAME, "draft", "report"))
        with self.assertRaisesRegex(ValueError, "rule kind"):
            reopened.set_commit_rules([[True, "report"]])
        self.store.rename("rename-again", "report", 2, "archive")
        self.assertEqual(len(reopened.commit_events()), 2)
        reopened.set_commit_rules([])
        self.store.delete("delete", "archive", 3)
        self.assertEqual(len(reopened.commit_events()), 2)


class NodeStorageTests(unittest.TestCase):
    """Verify node transitions, receipts, bounds and concurrency."""

    def setUp(self):
        """Create a fresh node database per test."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "nodes.sqlite"
        self.store = storage.Storage(self.path)
        self.views = storage.Views(self.path)

    def test_export_view_pins_binary_contents(self):
        """A later committed replacement leaves the exported bytes intact."""
        self.store.create("first", "café", b"\x00\xff")
        previous = export_view(self.views)
        self.store.replace("second", "café", 1, b"new")
        self.assertEqual(json.loads(previous), [["/café", "hex", "00ff"]])
        self.assertEqual(json.loads(export_view(self.views)), [["/café", "hex", "6e6577"]])

    def test_retained_view_survives_replace_and_reopen(self):
        """Named snapshots stay immutable and visible after reopening."""
        self.store.create("first", "report", b"before")
        self.views.save_view("morning", export_view(self.views))
        self.store.replace("second", "report", 1, b"after")
        self.assertEqual(storage.Views(self.path).saved_views(), ["morning"])
        self.assertEqual(json.loads(storage.Views(self.path).saved_view("morning")),
                         [["/report", "hex", "6265666f7265"]])
        with self.assertRaisesRegex(ValueError, "already exists"):
            storage.Views(self.path).save_view("morning", export_view(storage.Views(self.path)))
        with self.assertRaisesRegex(ValueError, "not found"):
            storage.Views(self.path).saved_view("missing")
        storage.Views(self.path).save_view("afternoon", export_view(storage.Views(self.path)))
        self.assertEqual(json.loads(export_history(self.views)), [
            ["/history"], ["/history/afternoon"],
            ["/history/afternoon/report", "hex", "6166746572"], ["/history/morning"],
            ["/history/morning/report", "hex", "6265666f7265"],
        ])

    def test_commit_events_only_record_committed_new_operations(self):
        """Reopen pending events, acknowledge one, and preserve receipt idempotence."""
        self.store.create("first", "report", b"before")
        self.assertEqual(self.views.commit_events(), [])
        self.views.enable_commit_events()
        self.store.replace("second", "report", 1, b"after")
        self.store.replace("second", "report", 1, b"after")
        with self.assertRaises(storage.GenerationConflict):
            self.store.replace("stale", "report", 1, b"stale")
        reopened = storage.Storage(self.path)
        ((sequence, operation, _, generation, name, target),) = storage.Views(self.path).commit_events()
        self.assertEqual((operation, generation, name, target), ("second", 2, "report", None))
        storage.Views(self.path).acknowledge_event(sequence)
        reopened.replace("second", "report", 1, b"after")
        self.assertEqual(storage.Views(self.path).commit_events(), [])
        reopened.replace("third", "report", 2, b"next")
        self.assertGreater(storage.Views(self.path).commit_events()[0][0], sequence)

    def test_branch_merge_is_atomic_and_branches_are_isolated(self):
        """Merge disjoint changes and roll back earlier names on conflict."""
        self.store.create("first", "a", b"one")
        self.store.create("second", "z", b"last")
        branch_path = self.path.with_name("branch.sqlite")
        self.views.fork(branch_path)
        branch = storage.Storage(branch_path)
        branch.replace("edit-a", "a", 1, b"two")
        self.assertEqual(self.store.snapshot("a"), (1, b"one"))
        self.assertEqual(self.views.merge(branch_path), 1)
        self.assertEqual(self.views.merge(branch_path), 0)
        self.assertEqual(self.store.snapshot("a"), (2, b"two"))

        other_path = self.path.with_name("other.sqlite")
        self.views.fork(other_path)
        other = storage.Storage(other_path)
        other.replace("edit-a", "a", 1, b"three")
        other.delete("delete-z", "z", 1)
        self.store.replace("edit-z", "z", 1, b"new")
        self.views.enable_commit_events()
        with self.assertRaisesRegex(storage.GenerationConflict, "conflict at z"):
            self.views.merge(other_path)
        self.assertEqual(self.store.snapshot("a"), (2, b"two"))
        self.assertEqual(self.views.commit_events(), [])

    def test_restore_keeps_the_prior_head_atomically(self):
        """Restore an old head while preserving newer bytes under another name."""
        self.store.create("first", "a", b"old")
        self.views.save_view("morning", export_view(self.views))
        self.store.replace("second", "a", 1, b"new")
        self.store.create("third", "b", b"added")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.views.restore("morning", "morning")
        self.assertEqual(self.store.snapshot("a"), (2, b"new"))
        self.views.enable_commit_events()
        self.assertEqual(self.views.restore("morning", "before-restore"), 2)
        self.assertEqual(self.store.snapshot("a"), (3, b"old"))
        self.assertIsNone(self.store.snapshot("b"))
        self.assertEqual(self.views.saved_view("before-restore"),
                         b'[["/a","hex","6e6577"],["/b","hex","6164646564"]]\n')
        self.assertEqual(len(self.views.commit_events()), 2)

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
            with self.subTest(name=name), self.assertRaises(ValueError):
                storage.validate_name(name)
        self.assertEqual(storage.validate_operation("é" * 128), "é" * 128)
        for operation in ("", "a" * 129):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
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

    def test_canonical_key_is_public_and_side_effect_free(self):
        """Expose the Briev request key without creating nodes or receipts."""
        request = storage.NodeRequest("alpha", contents=b"content")
        key = storage.canonical_key(storage.CREATE, "create-alpha", request)
        self.assertIsInstance(key, bytes)
        self.assertEqual(
            key, storage.canonical_key(storage.CREATE, "create-alpha", request)
        )
        self.assertTrue(key.startswith(b"1|"))
        self.assertIn(b"|616c706861||0|0|636f6e74656e74", key)
        self.assertEqual(
            key, storage.canonical_key(storage.CREATE, "create-alpha", request)
        )
        self.assertEqual(
            storage.canonical_key(
                storage.RENAME, "rename-alpha",
                storage.NodeRequest("alpha", target="beta", expected=2),
            ),
            storage.canonical_key(
                storage.RENAME, "rename-alpha",
                storage.NodeRequest("alpha", target="beta", expected=2),
            ),
        )
        self.assertIsNone(self.store.snapshot("alpha"))
        self.assertIsNone(self.store.receipt("create-alpha"))
        for kind in (True, "create"):
            with self.subTest(kind=kind), self.assertRaises(TypeError):
                storage.canonical_key(kind, "operation", request)
        with self.assertRaises(ValueError):
            storage.canonical_key(7, "operation", request)
        with self.assertRaises(ValueError):
            storage.canonical_key(storage.CREATE, "operation", storage.NodeRequest(""))
        with self.assertRaises(TypeError):
            storage.canonical_key(storage.CREATE, "operation", object())

    def test_admission_checks_roll_back_before_and_after_mutation(self):
        """Require both admission checks and roll back each denied write."""
        self.store.create("seed", "alpha", b"base")
        calls = []

        def allow_once_then_close():
            """Admit transaction entry, then withdraw before durability."""
            calls.append(len(calls))
            return len(calls) == 1

        request = storage.NodeRequest("alpha", expected=1, contents=b"changed")
        with self.assertRaises(PermissionError):
            self.store.apply(
                storage.REPLACE, "rollback-after", request,
                admit=allow_once_then_close,
            )
        self.assertEqual(calls, [0, 1])
        self.assertEqual(self.store.snapshot("alpha"), (1, b"base"))
        self.assertIsNone(self.store.receipt("rollback-after"))
        with self.assertRaises(PermissionError):
            self.store.apply(
                storage.REPLACE, "rollback-before", request, admit=lambda: False
            )
        self.assertEqual(self.store.snapshot("alpha"), (1, b"base"))
        self.assertIsNone(self.store.receipt("rollback-before"))

    def test_replays_and_generic_apply_recheck_admission(self):
        """Recheck authority for exact replays and non-record node kinds."""
        self.store.create("seed", "alpha", b"base")
        self.store.apply(
            storage.REPLACE, "replace-ok",
            storage.NodeRequest("alpha", expected=1, contents=b"new"),
            admit=lambda: True,
        )
        self.assertEqual(self.store.snapshot("alpha"), (2, b"new"))
        with self.assertRaises(PermissionError):
            self.store.apply(
                storage.REPLACE, "replace-ok",
                storage.NodeRequest("alpha", expected=1, contents=b"new"),
                admit=lambda: False,
            )
        self.assertEqual(self.store.snapshot("alpha"), (2, b"new"))
        self.assertEqual(self.store.receipt("replace-ok"), 2)
        request = storage.NodeRequest("alpha", expected=2, length=1)
        with self.assertRaises(PermissionError):
            self.store.apply(storage.TRUNCATE, "truncate-denied", request,
                             admit=lambda: False)
        self.assertEqual(self.store.snapshot("alpha"), (2, b"new"))
        self.assertIsNone(self.store.receipt("truncate-denied"))
        self.assertEqual(
            self.store.apply(storage.TRUNCATE, "truncate-ok", request,
                             admit=lambda: True),
            3,
        )
        self.assertEqual(self.store.snapshot("alpha"), (3, b"n"))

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
