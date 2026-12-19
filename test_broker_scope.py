# SPDX-License-Identifier: GPL-2.0-only
"""Exercise launcher-scoped broker authorization and durable audit logging."""

import json
import socket
import tempfile
import unittest
from pathlib import Path

import workspace_audit as audit
import workspace_policy as policy
import workspace_scope as scope
from workspace_broker import Broker, ScopeConfig, authorize_commit, dispatch, now_ns
from workspace_record import initialize, replace, snapshot


class ScopedBrokerTests(unittest.TestCase):
    """Drive the broker adapter through its real JSON dispatch path."""

    def setUp(self):
        """Create a fresh database, sockets, scope and audit sink."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / "record.sqlite"
        initialize(self.database)
        self.owner, self.owner_peer = socket.socketpair()
        self.operator, self.operator_peer = socket.socketpair()

    def tearDown(self):
        """Close socket pairs and clear global policy state."""
        for connection in (self.owner, self.owner_peer, self.operator, self.operator_peer):
            connection.close()
        policy.ws_reset()
        scope.reset()

    def start(self, config, audit_path=None):
        """Attach both endpoints to one Broker instance."""
        sink = None if audit_path is None else audit.AuditLog(audit_path)
        broker = Broker(self.database, config, sink)
        broker.peers.attach(self.owner)
        broker.peers.attach(self.operator)
        broker.observe(now_ns())
        return broker

    def send(self, broker, connection, role, fields):
        """Dispatch one JSON request exactly as the Unix server does."""
        return dispatch(broker, connection, role, json.dumps(fields).encode("ascii"))

    def propose(self, broker, operation, expected, contents):
        """Submit one client proposal."""
        return self.send(broker, self.owner, "client", {
            "command": "propose", "operation": operation, "expected": expected,
            "contents": contents.hex(),
        })

    def approve_and_commit(self, broker, number):
        """Approve one request as operator then commit it as owner."""
        approval = self.send(broker, self.operator, "operator",
                             {"command": "approve", "request": number})
        self.assertGreater(approval["deadline_ns"], 0)
        return self.send(broker, self.owner, "client",
                         {"command": "commit", "request": number})

    def test_prefix_scope_two_commits_then_exhausted(self):
        """Launcher prefix scope allows two fresh operations, then closes."""
        broker = self.start(
            ScopeConfig("ws-scope", "rec:", 60_000_000_000, uses=2, prefix=True)
        )
        self.assertEqual(self.propose(broker, "rec:one", 0, b"a"), {"request": 1})
        inspected = self.send(broker, self.operator, "operator", {"command": "inspect"})
        self.assertEqual(inspected["workspace"], "ws-scope")
        self.assertEqual(inspected["scope_operation"], "rec:")
        self.assertTrue(inspected["scope_prefix"])
        self.assertEqual(inspected["scope_remaining"], 2)
        self.assertGreater(inspected["scope_deadline_ns"], 0)
        self.assertEqual(inspected["operation"], "rec:one")
        self.assertEqual(self.approve_and_commit(broker, 1), {"generation": 1})
        self.assertEqual(scope.remaining(), 1)
        self.assertEqual(self.propose(broker, "rec:two", 1, b"bb"), {"request": 2})
        self.assertEqual(self.approve_and_commit(broker, 2), {"generation": 2})
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(self.propose(broker, "rec:three", 2, b"c"), {"error": "denied"})
        self.assertEqual(snapshot(self.database), (2, b"bb"))

    def test_scope_audit_records_decisions_without_payloads(self):
        """Audit persists scope metadata and never records payload contents."""
        audit_path = self.root / "audit.jsonl"
        broker = self.start(
            ScopeConfig("ws-audit", "rec:", 60_000_000_000, uses=1, prefix=True),
            audit_path,
        )
        self.assertEqual(self.propose(broker, "rec:one", 0, b"secret bytes"), {"request": 1})
        self.approve_and_commit(broker, 1)
        self.assertEqual(self.propose(broker, "rec:two", 1, b"more"), {"error": "denied"})
        records = audit.AuditLog(audit_path).read_records()
        events = [record["event"] for record in records]
        self.assertEqual(events.count("grant"), 1)
        self.assertEqual(events.count("propose"), 1)
        self.assertEqual(events.count("approve"), 1)
        self.assertEqual(events.count("commit"), 1)
        self.assertGreaterEqual(events.count("deny"), 1)
        self.assertTrue(all(record.get("workspace_id") == "ws-audit" for record in records))
        deny = [record for record in records if record["event"] == "deny"][-1]
        self.assertEqual(deny["reason"], "unapproved")
        for record in records:
            self.assertFalse(
                {"contents", "payload", "keystroke", "password", "secret", "key"}
                & set(record)
            )
        self.assertNotIn(b"secret bytes", audit_path.read_bytes())

    def test_armed_commit_rechecks_scope_liveness(self):
        """Revoking scope after arming aborts the storage admission check."""
        broker = self.start(
            ScopeConfig("ws-recheck", "rec:", 60_000_000_000, uses=1, prefix=True)
        )
        self.assertEqual(self.propose(broker, "rec:one", 0, b"x"), {"request": 1})
        self.send(broker, self.operator, "operator", {"command": "approve", "request": 1})
        owner = broker.peers.conn_id(self.owner)
        current = now_ns()
        authorize_commit(broker, owner, 1, current)
        scope.revoke()
        self.assertFalse(broker.commit_admit())
        self.assertEqual(policy.ws_phase(), 0)
        self.assertEqual(snapshot(self.database), (0, b""))

    def test_exact_scope_rejects_nonmatching_operation(self):
        """Without prefix mode only the exact launcher operation is accepted."""
        broker = self.start(
            ScopeConfig("ws-exact", "rec:one", 60_000_000_000, uses=1, prefix=False)
        )
        self.assertEqual(self.propose(broker, "rec:two", 0, b"x"), {"error": "denied"})
        self.assertEqual(self.propose(broker, "rec:one", 0, b"x"), {"request": 1})

    def test_conflict_consumes_scope_use_and_preserves_record(self):
        """A storage conflict is fail-closed for launcher scope uses."""
        replace(self.database, "seed", 0, b"seed", lambda: True)
        broker = self.start(
            ScopeConfig("ws-conflict", "rec:", 60_000_000_000, uses=1, prefix=True)
        )
        self.assertEqual(self.propose(broker, "rec:stale", 0, b"bad"), {"request": 1})
        self.send(broker, self.operator, "operator",
                  {"command": "approve", "request": 1})
        self.assertEqual(
            self.send(broker, self.owner, "client",
                      {"command": "commit", "request": 1}),
            {"error": "conflict"},
        )
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(snapshot(self.database), (1, b"seed"))
        receipt = self.send(broker, self.operator, "operator",
                            {"command": "receipt", "operation": "rec:stale"})
        self.assertIsNone(receipt["generation"])
        self.assertEqual(self.propose(broker, "rec:next", 1, b"ok"), {"error": "denied"})


if __name__ == "__main__":
    unittest.main()
