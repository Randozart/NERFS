# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the standalone mutation endpoint with the native store."""

import json
import tempfile
import unittest
from pathlib import Path

from workspace_native_mount import reply_for
from workspace_nodes import Storage


class NativeMountTests(unittest.TestCase):
    """Check durable native replies and strict separation from proposal commands."""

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
