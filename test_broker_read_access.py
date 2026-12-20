# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Briev read authorization and per-connection session binding."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import workspace_access as access
import workspace_policy as policy
import workspace_scope as scope
import workspace_session_binding as binding
from workspace_broker import Broker, ScopeConfig, dispatch, now_ns
from workspace_record import initialize as initialize_record


class PeerDouble:
    """Provide a pollable non-socket peer for in-process broker dispatch tests."""

    def __init__(self):
        """Open an idle descriptor that has no pending poll events."""
        self.descriptor = os.open("/dev/null", os.O_RDWR)

    def fileno(self):
        """Expose the idle descriptor to select.poll."""
        return self.descriptor

    def close(self):
        """Release the idle descriptor."""
        os.close(self.descriptor)


class BrokerReadAccessTests(unittest.TestCase):
    """Drive read gates and capability binding through broker dispatch."""

    def setUp(self):
        """Create a fresh database and three distinct socket-pair peers."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / "workspace.sqlite"
        initialize_record(self.database)
        self.owner = PeerDouble()
        self.operator = PeerDouble()
        self.other = PeerDouble()

    def tearDown(self):
        """Close sockets and clear compiled policy globals."""
        for connection in (self.owner, self.operator, self.other):
            connection.close()
        policy.ws_reset()
        scope.reset()

    def start(self, config=None, session_token=None):
        """Attach owner, operator and another client to one broker."""
        broker = Broker(self.database, config, session_token=session_token)
        broker.peers.attach(self.owner)
        broker.peers.attach(self.operator)
        broker.peers.attach(self.other)
        broker.observe(now_ns())
        return broker

    def send(self, broker, connection, role, fields):
        """Dispatch one JSON request exactly as the Unix server does."""
        return dispatch(broker, connection, role, json.dumps(fields).encode("ascii"))

    def snapshot(self, broker, connection=None):
        """Request the protected record snapshot."""
        return self.send(broker, connection or self.owner, "client",
                         {"command": "snapshot"})

    def test_briev_read_decision_boundaries(self):
        """Accept only live scope, valid clock and valid resource/operation pairs."""
        record = (access.RESOURCE_RECORD, access.OP_SNAPSHOT)
        node_list = (access.RESOURCE_NODE, access.OP_LIST)
        node_read = (access.RESOURCE_NODE, access.OP_READ)
        self.assertTrue(access.read_ok(1, 1, 10, 20, record))
        self.assertTrue(access.read_ok(1, 1, 10, 20, node_list))
        self.assertTrue(access.read_ok(1, 1, 10, 20, node_read))
        invalid = (
            (0, 1, 10, 20, record),
            (1, 0, 10, 20, record),
            (1, 1, -1, 20, record),
            (1, 1, 20, 20, record),
            (1, 1, 10, 20, (access.RESOURCE_RECORD, access.OP_LIST)),
            (1, 1, 10, 20, (access.RESOURCE_NODE, access.OP_SNAPSHOT)),
            (2, 1, 10, 20, record),
        )
        for values in invalid:
            with self.subTest(values=values):
                self.assertFalse(access.read_ok(*values))
        for invalid_pair in (record[0], list(record), (record[0],), record + (0,)):
            with self.subTest(invalid_pair=invalid_pair), self.assertRaises(TypeError):
                access.read_ok(1, 1, 10, 20, invalid_pair)
        with self.assertRaises(TypeError):
            access.read_ok(True, 1, 10, 20, record)

    def test_scoped_reads_decay_on_expiry_and_revocation(self):
        """A live scope permits reads; expiry and explicit revocation deny them."""
        deadline = now_ns() + 60_000_000_000
        broker = self.start(ScopeConfig("ws-read", "rec:", 60_000_000_000,
                                        deadline_ns=deadline))
        self.assertEqual(self.snapshot(broker), {"generation": 0, "contents": ""})
        self.assertEqual(
            self.send(broker, self.owner, "client", {"command": "node_list"}),
            {"nodes": []},
        )
        broker.nodes.create("seed", "alpha", b"secret")
        self.assertEqual(
            self.send(broker, self.owner, "client",
                      {"command": "node_snapshot", "name": "alpha"}),
            {"generation": 1, "contents": b"secret".hex()},
        )
        with patch("workspace_broker.now_ns", return_value=deadline):
            self.assertEqual(self.snapshot(broker), {"error": "denied"})
            self.assertEqual(
                self.send(broker, self.owner, "client", {"command": "node_list"}),
                {"error": "denied"},
            )
        scope.revoke()
        self.assertEqual(self.snapshot(broker), {"error": "denied"})

    def test_read_check_authorizes_without_releasing_contents(self):
        """Report allowance and existence without returning record or node bytes."""
        broker = self.start(ScopeConfig("ws-check", "rec:", 60_000_000_000))
        broker.nodes.create("seed", "alpha", b"secret")
        record = self.send(broker, self.owner, "client", {
            "command": "read_check", "resource": "record", "operation": "snapshot",
        })
        self.assertEqual(record, {"allowed": True})
        self.assertNotIn("contents", record)
        node = self.send(broker, self.owner, "client", {
            "command": "read_check", "resource": "node", "operation": "read",
            "name": "alpha",
        })
        self.assertEqual(node, {"allowed": True})
        self.assertNotIn("contents", node)
        self.assertEqual(
            self.send(broker, self.owner, "client", {
                "command": "read_check", "resource": "node", "operation": "read",
                "name": "missing",
            }),
            {"error": "not_found"},
        )
        for fields in (
            {"command": "read_check", "resource": "node", "operation": "read"},
            {"command": "read_check", "resource": "record", "operation": "list"},
            {"command": "read_check", "resource": "node", "operation": "list",
             "name": "alpha"},
            {"command": "read_check", "resource": "node", "operation": "read",
             "name": "alpha", "extra": 1},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.send(broker, self.owner, "client", fields),
                                 {"error": "invalid"})
        scope.revoke()
        self.assertEqual(
            self.send(broker, self.owner, "client", {
                "command": "read_check", "resource": "record",
                "operation": "snapshot",
            }),
            {"error": "denied"},
        )

    def test_unscoped_legacy_reads_remain_available(self):
        """Unscoped lab brokers keep legacy read behavior; node absence is explicit."""
        broker = self.start()
        self.assertEqual(self.snapshot(broker), {"generation": 0, "contents": ""})
        self.assertEqual(
            self.send(broker, self.owner, "client", {
                "command": "read_check", "resource": "node", "operation": "read",
                "name": "absent",
            }),
            {"error": "not_found"},
        )

    def test_session_capability_is_bound_per_connection(self):
        """Require a matching capability for each client connection."""
        token = binding.generate_token()
        broker = self.start(session_token=token)
        self.assertEqual(self.snapshot(broker), {"error": "denied"})
        self.assertEqual(
            self.send(broker, self.owner, "client",
                      {"command": "bind", "token": "0" * 64}),
            {"error": "denied"},
        )
        self.assertEqual(
            self.send(broker, self.owner, "client",
                      {"command": "bind", "token": token}),
            {"bound": True},
        )
        self.assertEqual(self.snapshot(broker), {"generation": 0, "contents": ""})
        self.assertEqual(self.snapshot(broker, self.other), {"error": "denied"})
        self.assertEqual(
            self.send(broker, self.other, "client",
                      {"command": "bind", "token": token}),
            {"bound": True},
        )
        self.assertEqual(self.snapshot(broker, self.other),
                         {"generation": 0, "contents": ""})
        other_id = broker.peers.conn_id(self.other)
        broker.disconnect(self.other)
        self.assertNotIn(other_id, broker.bound_connections)

    def test_bind_rejects_legacy_invalid_and_impossible_shapes(self):
        """Reject binding on legacy brokers and malformed bind fields."""
        legacy = self.start()
        self.assertEqual(
            self.send(legacy, self.owner, "client",
                      {"command": "bind", "token": "0" * 64}),
            {"error": "invalid"},
        )
        token = binding.generate_token()
        broker = self.start(session_token=token)
        for fields in (
            {"command": "bind"},
            {"command": "bind", "token": "A" * 64},
            {"command": "bind", "token": token, "extra": 1},
            {"command": "bind", "token": 7},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.send(broker, self.owner, "client", fields),
                                 {"error": "invalid"})


if __name__ == "__main__":
    unittest.main()
