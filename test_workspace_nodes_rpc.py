# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the strict JSON adapter for Briev-owned multi-node storage."""

import tempfile
import unittest
from pathlib import Path

import workspace_nodes as storage
import workspace_nodes_rpc as rpc


class NodeRpcTests(unittest.TestCase):
    """Verify proposal parsing, policy binding, mutation and read replies."""

    def setUp(self):
        """Create a fresh node store for each test."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "nodes.sqlite"
        self.store = storage.Storage(self.path)

    def proposal(self, **fields):
        """Parse one proposal after supplying its node_propose command."""
        return rpc.parse_node_proposal({"command": "node_propose", **fields})

    def test_parse_payload_kinds_and_inspect_projection(self):
        """Accept exact content-kind fields and expose a bounded operator view."""
        create = self.proposal(
            kind="create", operation="create-a", source="alpha", expected=0,
            contents="6869",
        )
        self.assertEqual(
            (create.kind, create.kind_name, create.target, create.length),
            (storage.CREATE, "create", "", 0),
        )
        self.assertEqual(create.contents, b"hi")
        self.assertEqual(
            create.request_key, storage.canonical_key(
                storage.CREATE, "create-a",
                storage.NodeRequest("alpha", expected=0, contents=b"hi"),
            ),
        )
        self.assertEqual(rpc.binding_for(create), create.binding)
        self.assertTrue(create.binding.startswith("node:"))
        self.assertEqual(len(create.binding), 69)
        self.assertEqual(rpc.payload_bytes(create), b"hi")
        self.assertEqual(
            rpc.inspect_node_proposal(create),
            {
                "operation": "create-a", "kind": "create", "source": "alpha",
                "expected": 0, "length": 0, "contents": "6869",
            },
        )
        replace = self.proposal(
            kind="replace", operation="replace-a", source="alpha", expected=1,
            contents="",
        )
        self.assertEqual((replace.kind, replace.contents), (storage.REPLACE, b""))
        append = self.proposal(
            kind="append", operation="append-a", source="alpha", expected=2,
            contents="ff00",
        )
        self.assertEqual((append.kind, append.contents), (storage.APPEND, b"\xff\x00"))

    def test_parse_metadata_kinds_and_inspect_projection(self):
        """Accept exact truncate, rename and delete fields without payloads."""
        truncate = self.proposal(
            kind="truncate", operation="truncate-a", source="alpha", expected=3,
            length=2,
        )
        self.assertEqual(truncate.kind, storage.TRUNCATE)
        self.assertEqual((truncate.length, truncate.contents), (2, b""))
        self.assertEqual(rpc.payload_bytes(truncate), b"")
        rename = self.proposal(
            kind="rename", operation="rename-a", source="alpha", expected=4,
            target="beta",
        )
        self.assertEqual((rename.kind, rename.target), (storage.RENAME, "beta"))
        view = rpc.inspect_node_proposal(rename)
        self.assertEqual(view["target"], "beta")
        self.assertEqual(view["contents"], "")
        delete = rpc.parse_node_proposal({
            "kind": "delete", "operation": "delete-b", "source": "beta",
            "expected": 5,
        })
        self.assertEqual(delete.kind, storage.DELETE)
        self.assertEqual(rpc.inspect_node_proposal(delete)["length"], 0)
        self.assertNotIn("target", rpc.inspect_node_proposal(delete))

    def test_parse_rejects_unknown_missing_and_wrong_typed_fields(self):
        """Reject ambiguous JSON shapes before any policy or storage action."""
        base = {
            "kind": "create", "operation": "create-a", "source": "alpha",
            "expected": 0, "contents": "61",
        }
        malformed = [
            None,
            [],
            {**base, "command": "node_list"},
            {**base, "extra": 1},
            {key: value for key, value in base.items() if key != "contents"},
            {**base, "kind": "read"},
            {**base, "kind": 1},
            {**base, "expected": True},
            {**base, "expected": 0.0},
            {**base, "expected": "0"},
            {**base, "operation": 1},
            {**base, "source": None},
            {**base, "contents": 61},
            {**base, "contents": "6"},
            {**base, "contents": "6G"},
            {**base, "contents": "6a6A"},
            {**base, "contents": " 61"},
            {**base, "length": 0},
        ]
        for msg in malformed:
            with self.subTest(msg=msg), self.assertRaises((TypeError, ValueError)):
                rpc.parse_node_proposal(msg)

        rename = {
            "kind": "rename", "operation": "rename-a", "source": "alpha",
            "expected": 1, "target": 2,
        }
        truncate = {
            "kind": "truncate", "operation": "truncate-a", "source": "alpha",
            "expected": 1, "length": True,
        }
        with self.assertRaises(TypeError):
            rpc.parse_node_proposal(rename)
        with self.assertRaises(TypeError):
            rpc.parse_node_proposal(truncate)

    def test_parse_delegates_names_operations_and_bounds_to_briev(self):
        """Keep node-name, operation and payload constraints in Briev policy."""
        valid = {
            "kind": "create", "operation": "create-a", "source": "alpha",
            "expected": 0, "contents": "61",
        }
        invalid = [
            {**valid, "source": ""},
            {**valid, "source": "."},
            {**valid, "source": ".."},
            {**valid, "source": "a/b"},
            {**valid, "source": "a\\b"},
            {**valid, "source": "a\nb"},
            {**valid, "source": "x" * 65},
            {**valid, "operation": ""},
            {**valid, "operation": "x" * 129},
            {**valid, "expected": 1},
            {**valid, "contents": "61" * (storage.MAX_NODE_BYTES + 1)},
        ]
        for msg in invalid:
            with self.subTest(msg=msg), self.assertRaises(ValueError):
                rpc.parse_node_proposal(msg)

    def test_binding_depends_on_every_exact_request_field(self):
        """Change the canonical key and binding whenever any request field changes."""
        base = {
            "kind": "replace", "operation": "replace-a", "source": "alpha",
            "expected": 2, "contents": "61",
        }
        original = rpc.parse_node_proposal(base)
        variants = [
            {**base, "operation": "replace-b"},
            {**base, "source": "beta"},
            {**base, "expected": 3},
            {**base, "contents": "62"},
            {**base, "kind": "append"},
            {
                "kind": "rename", "operation": "replace-a", "source": "alpha",
                "expected": 2, "target": "beta",
            },
            {
                "kind": "truncate", "operation": "replace-a", "source": "alpha",
                "expected": 2, "length": 2,
            },
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                changed = rpc.parse_node_proposal(variant)
                self.assertNotEqual(changed.request_key, original.request_key)
                self.assertNotEqual(changed.binding, original.binding)
        self.assertEqual(
            rpc.binding_for(original),
            rpc.parse_node_proposal(base).binding,
        )
        with self.assertRaises(TypeError):
            rpc.binding_for(object())
        with self.assertRaises(TypeError):
            rpc.binding_for(storage.NodeRequest("alpha"))

    def apply_fields(self, fields):
        """Parse and apply one proposal with an open Briev admission callback."""
        return rpc.apply_node_proposal(
            self.store, rpc.parse_node_proposal(fields), admit=lambda: True
        )

    def test_apply_content_kinds_through_storage(self):
        """Route create, replace and append through admission-checked storage."""
        self.assertEqual(
            self.apply_fields({
                "kind": "create", "operation": "create-a", "source": "alpha",
                "expected": 0, "contents": "6162",
            }),
            1,
        )
        self.assertEqual(self.store.snapshot("alpha"), (1, b"ab"))
        self.assertEqual(
            self.apply_fields({
                "kind": "replace", "operation": "replace-a", "source": "alpha",
                "expected": 1, "contents": "78",
            }),
            2,
        )
        self.assertEqual(
            self.apply_fields({
                "kind": "append", "operation": "append-a", "source": "alpha",
                "expected": 2, "contents": "79",
            }),
            3,
        )
        self.assertEqual(self.store.snapshot("alpha"), (3, b"xy"))

    def test_apply_metadata_kinds_through_storage(self):
        """Route truncate, rename and delete through admission-checked storage."""
        self.store.create("create-a", "alpha", b"xy")
        self.assertEqual(
            self.apply_fields({
                "kind": "truncate", "operation": "truncate-a", "source": "alpha",
                "expected": 1, "length": 1,
            }),
            2,
        )
        self.assertEqual(self.store.snapshot("alpha"), (2, b"x"))
        self.assertEqual(
            self.apply_fields({
                "kind": "rename", "operation": "rename-a", "source": "alpha",
                "expected": 2, "target": "beta",
            }),
            3,
        )
        self.assertEqual(self.store.snapshot("alpha"), None)
        self.assertEqual(self.store.snapshot("beta"), (3, b"x"))
        self.assertEqual(
            self.apply_fields({
                "kind": "delete", "operation": "delete-b", "source": "beta",
                "expected": 3,
            }),
            0,
        )
        self.assertIsNone(self.store.snapshot("beta"))
        self.assertEqual(self.store.receipt("delete-b"), 0)

    def test_apply_rechecks_admission_and_rolls_back(self):
        """Reject denied or revoked admissions without leaving node state."""
        create = rpc.parse_node_proposal({
            "kind": "create", "operation": "create-a", "source": "alpha",
            "expected": 0, "contents": "61",
        })
        with self.assertRaises(PermissionError):
            rpc.apply_node_proposal(self.store, create, admit=lambda: False)
        self.assertIsNone(self.store.snapshot("alpha"))
        self.assertIsNone(self.store.receipt("create-a"))

        calls = []

        def allow_once_then_close():
            """Permit transaction entry and reject the final durability check."""
            calls.append(len(calls))
            return len(calls) == 1

        with self.assertRaises(PermissionError):
            rpc.apply_node_proposal(self.store, create, admit=allow_once_then_close)
        self.assertEqual(calls, [0, 1])
        self.assertIsNone(self.store.snapshot("alpha"))
        self.assertIsNone(self.store.receipt("create-a"))

        with self.assertRaises(TypeError):
            rpc.apply_node_proposal(object(), create)
        with self.assertRaises(TypeError):
            rpc.apply_node_proposal(self.store, storage.NodeRequest("alpha"))
        with self.assertRaises(TypeError):
            rpc.payload_bytes(object())
        with self.assertRaises(TypeError):
            rpc.inspect_node_proposal(object())

    def test_read_helpers_and_receipt_projection(self):
        """Serve bounded queries and distinguish absence from invalid input."""
        self.assertEqual(rpc.list_message(self.store), {"nodes": []})
        with self.assertRaises(LookupError):
            rpc.snapshot_message(self.store, {"name": "alpha"})
        self.assertEqual(self.store.create("create-alpha", "alpha", b"hi"), 1)
        self.assertEqual(rpc.list_message(self.store), {
            "nodes": [{"name": "alpha", "generation": 1, "length": 2}],
        })
        self.assertEqual(
            rpc.snapshot_message(
                self.store, {"command": "node_snapshot", "name": "alpha"}
            ),
            {"generation": 1, "contents": "6869"},
        )
        with self.assertRaises(LookupError):
            rpc.snapshot_message(self.store, {"name": "missing"})
        self.assertEqual(
            rpc.receipt_message(
                self.store, {"command": "node_receipt", "operation": "create-alpha"}
            ),
            {"generation": 1},
        )
        self.assertEqual(
            rpc.receipt_message(self.store, {"operation": "unknown-op"}),
            {"generation": None},
        )
        bad_queries = [
            None,
            [],
            {"name": "alpha", "extra": 1},
            {"command": "node_list", "name": "alpha"},
            {"name": 1},
            {},
        ]
        for query in bad_queries:
            with self.subTest(query=query), self.assertRaises((TypeError, ValueError)):
                rpc.snapshot_message(self.store, query)
        for query in (
            None, {"operation": "create-alpha", "extra": 1},
            {"command": "node_snapshot", "operation": "create-alpha"},
            {"operation": None}, {},
        ):
            with self.subTest(query=query), self.assertRaises((TypeError, ValueError)):
                rpc.receipt_message(self.store, query)
        with self.assertRaises(ValueError):
            rpc.snapshot_message(self.store, {"name": "a/b"})
        with self.assertRaises(ValueError):
            rpc.receipt_message(self.store, {"operation": ""})


if __name__ == "__main__":
    unittest.main()
