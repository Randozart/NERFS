# SPDX-License-Identifier: GPL-2.0-only
"""Exercise multi-node broker proposals, commits, scope and receipts."""

import json
import socket
import tempfile
import unittest
from pathlib import Path

import workspace_audit as audit
import workspace_policy as policy
import workspace_scope as scope
from workspace_broker import Broker, ScopeConfig, dispatch, now_ns
from workspace_record import initialize as initialize_record
from workspace_record import snapshot as record_snapshot


def node_proposal(kind, operation, source, expected, **extra):
    """Build one validated-shape node_propose message for a broker test."""
    fields = {
        "command": "node_propose", "kind": kind, "operation": operation,
        "source": source, "expected": expected,
    }
    fields.update(extra)
    return fields


def read_node(broker, connection, name):
    """Fetch one snapshot through the client endpoint."""
    return dispatch(broker, connection, "client",
                    json.dumps({"command": "node_snapshot", "name": name}).encode("ascii"))


class BrokerNodeTests(unittest.TestCase):
    """Drive multi-node commands through the real JSON dispatch path."""

    def setUp(self):
        """Create a fresh database and distinct socket-pair peers."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / "workspace.sqlite"
        initialize_record(self.database)
        self.owner, self.owner_peer = socket.socketpair()
        self.operator, self.operator_peer = socket.socketpair()
        self.other, self.other_peer = socket.socketpair()

    def tearDown(self):
        """Close peer sockets and clear process-global policy state."""
        for connection in (
            self.owner, self.owner_peer, self.operator, self.operator_peer,
            self.other, self.other_peer,
        ):
            connection.close()
        policy.ws_reset()
        scope.reset()

    def start(self, config=None, audit_path=None):
        """Attach the owner, operator and a second client to one broker."""
        sink = None if audit_path is None else audit.AuditLog(audit_path)
        broker = Broker(self.database, config, sink)
        broker.peers.attach(self.owner)
        broker.peers.attach(self.operator)
        broker.peers.attach(self.other)
        broker.observe(now_ns())
        return broker

    def send(self, broker, connection, role, fields):
        """Dispatch one JSON message exactly as the Unix server does."""
        return dispatch(broker, connection, role, json.dumps(fields).encode("ascii"))

    def propose(self, broker, fields):
        """Submit one client node proposal."""
        return self.send(broker, self.owner, "client", fields)

    def approve(self, broker, number):
        """Approve one pending node request through the operator endpoint."""
        return self.send(broker, self.operator, "operator",
                         {"command": "approve", "request": number})

    def commit(self, broker, number):
        """Submit one client node commit."""
        return self.send(broker, self.owner, "client",
                         {"command": "node_commit", "request": number})

    def approved_commit(self, broker, fields):
        """Propose, approve and commit one exact node mutation."""
        proposed = self.propose(broker, fields)
        self.assertIn("request", proposed)
        self.assertGreater(self.approve(broker, proposed["request"])["deadline_ns"], 0)
        return self.commit(broker, proposed["request"])

    def test_node_create_inspect_commit_and_reads(self):
        """Create one node, inspect exact approval facts and read it back."""
        broker = self.start()
        self.assertEqual(
            self.send(broker, self.owner, "client", {"command": "node_list"}),
            {"nodes": []},
        )
        fields = node_proposal(
            "create", "create-alpha", "alpha", 0, contents=b"hello".hex()
        )
        self.assertEqual(self.propose(broker, fields), {"request": 1})
        inspected = self.send(broker, self.operator, "operator",
                              {"command": "inspect"})
        self.assertEqual(inspected["request"], 1)
        self.assertEqual(inspected["kind"], "create")
        self.assertEqual(inspected["contents"], b"hello".hex())
        self.assertEqual(
            self.send(broker, self.other, "client",
                      {"command": "node_commit", "request": 1}),
            {"error": "denied"},
        )
        self.assertEqual(self.commit(broker, 1), {"error": "denied"})
        self.assertGreater(self.approve(broker, 1)["deadline_ns"], 0)
        self.assertEqual(self.commit(broker, 1), {"generation": 1})
        self.assertEqual(
            read_node(broker, self.owner, "alpha"),
            {"generation": 1, "contents": b"hello".hex()},
        )
        self.assertEqual(
            self.send(broker, self.owner, "client", {"command": "node_list"}),
            {"nodes": [{"name": "alpha", "generation": 1, "length": 5}]},
        )

    def test_node_replace_append_and_truncate(self):
        """Advance generations through replace, append and truncate."""
        broker = self.start()
        self.approved_commit(
            broker, node_proposal("create", "create-a", "a", 0, contents=b"hello".hex())
        )
        self.assertEqual(
            self.approved_commit(
                broker, node_proposal("replace", "replace-a", "a", 1,
                                      contents=b"hi".hex())
            ),
            {"generation": 2},
        )
        self.assertEqual(
            self.approved_commit(
                broker, node_proposal("append", "append-a", "a", 2,
                                      contents=b"!".hex())
            ),
            {"generation": 3},
        )
        self.assertEqual(
            read_node(broker, self.owner, "a"),
            {"generation": 3, "contents": b"hi!".hex()},
        )
        self.assertEqual(
            self.approved_commit(
                broker, node_proposal("truncate", "truncate-a", "a", 3,
                                      length=1)
            ),
            {"generation": 4},
        )
        self.assertEqual(
            read_node(broker, self.owner, "a"),
            {"generation": 4, "contents": b"h".hex()},
        )

    def test_node_rename_delete_and_receipts(self):
        """Rename and delete at exact generations and resolve receipts."""
        broker = self.start()
        self.approved_commit(
            broker, node_proposal("create", "create-a", "a", 0, contents=b"h".hex())
        )
        self.assertEqual(
            self.approved_commit(
                broker, node_proposal("rename", "rename-a", "a", 1, target="b")
            ),
            {"generation": 2},
        )
        self.assertEqual(read_node(broker, self.owner, "a"), {"error": "not_found"})
        self.assertEqual(
            read_node(broker, self.owner, "b"),
            {"generation": 2, "contents": b"h".hex()},
        )
        self.assertEqual(
            self.approved_commit(
                broker, node_proposal("delete", "delete-b", "b", 2)
            ),
            {"generation": 0},
        )
        self.assertEqual(
            self.send(broker, self.operator, "operator",
                      {"command": "node_receipt", "operation": "delete-b"}),
            {"generation": 0},
        )
        self.assertEqual(
            self.send(broker, self.owner, "client", {"command": "node_list"}),
            {"nodes": []},
        )

    def test_node_exact_scope_exhaustion(self):
        """Bind one exact node operation to launcher scope and exhaust its use."""
        exact = self.start(ScopeConfig("ws-exact", "node-one", 60_000_000_000))
        wrong = node_proposal("create", "node-other", "a", 0, contents=b"x".hex())
        self.assertEqual(self.propose(exact, wrong), {"error": "denied"})
        allowed = node_proposal("create", "node-one", "a", 0, contents=b"x".hex())
        self.assertEqual(self.approved_commit(exact, allowed), {"generation": 1})
        self.assertEqual(scope.remaining(), 0)
        later = node_proposal("replace", "node-one", "a", 1, contents=b"y".hex())
        self.assertEqual(self.propose(exact, later), {"error": "denied"})

    def test_node_prefix_scope_conflict_consumes_use(self):
        """Allow prefixed node operations and consume uses on stale conflicts."""
        broker = self.start(
            ScopeConfig("ws-prefix", "node-", 60_000_000_000, uses=3, prefix=True)
        )
        self.approved_commit(
            broker, node_proposal("create", "node-create", "b", 0,
                                  contents=b"seed".hex())
        )
        stale = node_proposal("replace", "node-stale", "b", 1, contents=b"bad".hex())
        proposed = self.propose(broker, stale)
        self.assertIn("request", proposed)
        self.assertEqual(broker.nodes.replace("seed-advance", "b", 1, b"seed!"), 2)
        self.approve(broker, proposed["request"])
        self.assertEqual(self.commit(broker, proposed["request"]),
                         {"error": "conflict"})
        self.assertEqual(
            read_node(broker, self.owner, "b"),
            {"generation": 2, "contents": b"seed!".hex()},
        )
        self.assertEqual(
            self.send(broker, self.operator, "operator",
                      {"command": "node_receipt", "operation": "node-stale"}),
            {"generation": None},
        )
        self.assertEqual(scope.remaining(), 1)
        self.approved_commit(
            broker, node_proposal("replace", "node-good", "b", 2,
                                  contents=b"ok".hex())
        )

    def test_node_validation_and_audit_exclude_payloads(self):
        """Reject malformed proposals and never copy node bytes into audit."""
        audit_path = self.root / "audit.jsonl"
        broker = self.start(
            ScopeConfig("ws-node-audit", "node-", 60_000_000_000, uses=2,
                        prefix=True),
            audit_path,
        )
        invalid = (
            node_proposal("create", "x", "a", 0, contents="ABCD"),
            node_proposal("create", "x", "a/b", 0, contents="00"),
            node_proposal("create", "x", "a", True, contents="00"),
            node_proposal("truncate", "x", "a", 1, length=0, contents="00"),
            node_proposal("rename", "x", "a", 1, target="b", length=0),
        )
        for fields in invalid:
            with self.subTest(fields=fields):
                self.assertEqual(self.propose(broker, fields),
                                 {"error": "invalid"})
        allowed = node_proposal("create", "node-audit", "a", 0,
                                contents=b"do not log this".hex())
        self.approved_commit(broker, allowed)
        records = audit.AuditLog(audit_path).read_records()
        events = [record["event"] for record in records]
        self.assertIn("propose", events)
        self.assertIn("approve", events)
        self.assertIn("commit", events)
        self.assertNotIn(b"do not log this", audit_path.read_bytes())
        self.assertTrue(all(
            not {"contents", "payload", "key", "secret"} & set(record)
            for record in records
        ))

    def test_record_and_node_mutations_remain_available(self):
        """Preserve the single-record route beside the node namespace."""
        broker = self.start()
        self.assertEqual(
            self.send(broker, self.owner, "client", {"command": "snapshot"}),
            {"generation": 0, "contents": ""},
        )
        proposed = self.send(broker, self.owner, "client", {
            "command": "propose", "operation": "record-one", "expected": 0,
            "contents": b"record".hex(),
        })
        self.assertEqual(proposed, {"request": 1})
        self.approve(broker, 1)
        self.assertEqual(
            self.send(broker, self.owner, "client",
                      {"command": "commit", "request": 1}),
            {"generation": 1},
        )
        self.assertEqual(record_snapshot(self.database), (1, b"record"))
        self.approved_commit(
            broker, node_proposal("create", "node-one", "alpha", 0,
                                  contents=b"node".hex())
        )
        self.assertEqual(
            read_node(broker, self.owner, "alpha"),
            {"generation": 1, "contents": b"node".hex()},
        )


if __name__ == "__main__":
    unittest.main()
