# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the standalone mutation endpoint with the native store."""

import json
import tempfile
import unittest
from pathlib import Path

from workspace_native_mount import reply_for
from workspace_nodes import (
    CREATE,
    MKDIR,
    RENAME,
    GenerationConflict,
    GraphObjects,
    NamespaceRequest,
    Storage,
    Views,
)


class NativeMountTests(unittest.TestCase):
    """Check durable native replies and strict separation from proposal commands."""

    def test_move_directory_keeps_open_identity_and_rejects_cycles(self):
        """A subtree moves atomically, carrying opened file identities."""
        with tempfile.TemporaryDirectory() as directory:
            store = Storage(Path(directory) / "native.sqlite")
            handles = GraphObjects(store.path)
            store.graph_namespace("a", NamespaceRequest(MKDIR, "a", None, False))
            store.graph_namespace("sub", NamespaceRequest(MKDIR, "a/sub", None, False))
            store.graph_namespace("file", NamespaceRequest(CREATE, "a/sub/note", None, False))
            identity, version, *_ = handles.graph_open("a/sub/note")
            with self.assertRaisesRegex(ValueError, "into itself"):
                store.graph_namespace("cycle", NamespaceRequest(RENAME, "a", "a/sub/move", False))
            self.assertEqual(handles.graph_open("a/sub/note")[:2], (identity, version))
            views = Views(store.path)
            views.enable_commit_events()
            store.graph_namespace("move", NamespaceRequest(RENAME, "a", "renamed", False))
            self.assertEqual(len(views.commit_events()), 1)
            self.assertEqual(handles.graph_open("renamed/sub/note")[:2], (identity, version))
            self.assertEqual(handles.graph_commit("write", identity, version, b"moved"), 3)

    def test_graph_identity_survives_move_and_rejects_replaced_target(self):
        """A moved handle resolves the new path and an overwritten ID becomes stale."""
        with tempfile.TemporaryDirectory() as directory:
            store = Storage(Path(directory) / "native.sqlite")
            handles = GraphObjects(store.path)
            store.graph_namespace("mkdir", NamespaceRequest(MKDIR, "project", None, False))
            store.graph_namespace("create", NamespaceRequest(CREATE, "project/note", None, False))
            store.create("source", "note", b"initial")
            source, version, *_ = handles.graph_open("note")
            target, target_version, *_ = handles.graph_open("project/note")
            store.graph_namespace("move", NamespaceRequest(RENAME, "note", "project/note", False))
            self.assertEqual(handles.graph_open("project/note")[:2], (source, version))
            with self.assertRaises(GenerationConflict):
                handles.graph_commit("stale", target, target_version, b"stale")
            self.assertEqual(handles.graph_commit("update", source, version, b"new"), 3)
            self.assertEqual(handles.graph_open("project/note"), (source, version + 1, 3, b"new"))
            self.assertIsNone(store.snapshot("note"))

    def test_graph_rename_replaces_atomically_and_replays_once(self):
        """Check no-replace, destination identity, and durable rename delivery."""
        with tempfile.TemporaryDirectory() as directory:
            store = Storage(Path(directory) / "native.sqlite")
            store.create("initial", "note", b"before")
            store.create("temp", "temp", b"after")
            views = Views(store.path)
            views.set_commit_rules([[RENAME, "note"]])
            request = {
                "command": "graph_namespace", "kind": RENAME, "operation": "rename",
                "source": "temp", "target": "note", "no_replace": True,
            }
            self.assertEqual(json.loads(reply_for(store, json.dumps(request).encode())),
                             {"error": "exists"})
            self.assertEqual(store.snapshot("note"), (1, b"before"))
            request["no_replace"] = False
            packet = json.dumps(request).encode()
            for _ in range(2):
                self.assertEqual(json.loads(reply_for(store, packet)),
                                 {"generation": 2, "revision": 0})
            self.assertEqual(store.graph_snapshot("note"), (2, b"after", 2))
            self.assertIsNone(store.snapshot("temp"))
            self.assertEqual(len(views.commit_events()), 1)

    def test_graph_create_replays_the_original_revision(self):
        """An exact create retry cannot pick up the revision of a recreated name."""
        with tempfile.TemporaryDirectory() as directory:
            store = Storage(Path(directory) / "native.sqlite")
            packet = json.dumps({
                "command": "graph_namespace", "kind": CREATE, "operation": "first",
                "source": "note", "target": None, "no_replace": False,
            }).encode()
            self.assertEqual(json.loads(reply_for(store, packet)), {"generation": 1, "revision": 1})
            store.delete("delete", "note", 1)
            store.create("recreate", "note", b"recreated")
            self.assertEqual(json.loads(reply_for(store, packet)), {"generation": 1, "revision": 1})
            self.assertEqual(store.graph_snapshot("note"), (1, b"recreated", 3))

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
