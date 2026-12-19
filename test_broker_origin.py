# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signed broker origin verification, scope derivation and audit."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import workspace_audit as audit
import workspace_origin as origin
import workspace_policy as policy
import workspace_scope as scope
from workspace_broker import (
    Broker,
    now_ns,
    origin_scope_from_args,
    resolve_scope,
)


class BrokerOriginTests(unittest.TestCase):
    """Bind verified Ed25519 launcher grants to exact broker scopes."""

    def setUp(self):
        """Create a fresh keypair, state path and valid signed grant."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.private = self.root / "launcher.pem"
        self.public = self.root / "launcher.pub"
        self.launcher_id = origin.generate_keypair(self.private, self.public)
        self.issued = now_ns()
        self.deadline = self.issued + 60_000_000_000
        self.nonce = "11" * 32
        self.grant = origin.OriginGrant(
            workspace="ws-origin",
            operation="rec:",
            prefix=True,
            uses=2,
            client_uid=100001,
            session_id="sess-smoke",
            session_nonce=self.nonce,
            issued_ns=self.issued,
            deadline_ns=self.deadline,
            launcher_id=self.launcher_id,
        )
        self.record = origin.sign_grant(self.grant, self.private, self.public)
        self.grant_path = self.root / "grant.json"
        origin.save_signed_grant(self.record, self.grant_path)

    def tearDown(self):
        """Clear compiled broker policy state after each test."""
        policy.ws_reset()
        scope.reset()

    def args(self, **overrides):
        """Build parsed broker options for signed-origin verification."""
        fields = {
            "origin_grant": self.grant_path,
            "origin_public_key": self.public,
            "session_nonce": self.nonce,
            "client_uid": 100001,
            "workspace": None,
            "allow_operation": None,
            "scope_prefix": False,
            "scope_uses": 1,
            "scope_ttl": 60,
        }
        fields.update(overrides)
        return SimpleNamespace(**fields)

    def test_resolve_scope_derives_exact_deadline_and_inspection(self):
        """Use the signed scope and expose verified origin facts to inspection."""
        config, metadata = resolve_scope(self.args())
        self.assertEqual(config.workspace, "ws-origin")
        self.assertEqual(config.operation, "rec:")
        self.assertTrue(config.prefix)
        self.assertEqual(config.uses, 2)
        self.assertEqual(config.deadline_ns, self.deadline)
        self.assertEqual(metadata["session_id"], "sess-smoke")
        self.assertEqual(metadata["launcher_id"], self.launcher_id)
        self.assertEqual(metadata["session_nonce"], self.nonce)
        self.assertEqual(metadata["client_uid"], 100001)
        self.assertEqual(metadata["deadline_ns"], self.deadline)
        database = self.root / "workspace.sqlite"
        broker = Broker(database, config, origin=metadata)
        inspected = broker.inspect()
        self.assertTrue(inspected["origin_verified"])
        self.assertEqual(inspected["origin_session_id"], "sess-smoke")
        self.assertEqual(inspected["origin_launcher_id"], self.launcher_id)
        self.assertEqual(inspected["origin_client_uid"], 100001)
        self.assertEqual(inspected["scope_deadline_ns"], self.deadline)
        self.assertEqual(scope.remaining(), 2)

    def test_audit_records_origin_without_grant_material(self):
        """Attach session and launcher evidence without logging signature bytes."""
        config, metadata = resolve_scope(self.args())
        audit_path = self.root / "audit.jsonl"
        Broker(self.root / "workspace.sqlite", config,
               audit.AuditLog(audit_path), origin=metadata)
        records = audit.AuditLog(audit_path).read_records()
        grant = [record for record in records if record["event"] == "grant"]
        self.assertEqual(len(grant), 1)
        self.assertEqual(grant[0]["session_id"], "sess-smoke")
        self.assertEqual(grant[0]["launcher_id"], self.launcher_id)
        self.assertEqual(grant[0]["workspace_id"], "ws-origin")
        raw = audit_path.read_bytes()
        self.assertNotIn(self.record["signature"].encode("ascii"), raw)
        self.assertNotIn(self.nonce.encode("ascii"), raw)

    def test_rejects_nonce_uid_tamper_and_expiry(self):
        """Fail closed on wrong session, client UID, tamper and deadline."""
        with (
            patch("workspace_broker.now_ns", return_value=self.deadline),
            self.assertRaises(origin.OriginError),
        ):
            resolve_scope(self.args())
        with self.assertRaises(origin.OriginError):
            resolve_scope(self.args(session_nonce="22" * 32))
        with self.assertRaises(origin.OriginError):
            resolve_scope(self.args(client_uid=100002))
        tampered = dict(self.record)
        tampered["workspace"] = "ws-other"
        origin.save_signed_grant(tampered, self.grant_path)
        with self.assertRaises(origin.OriginError):
            resolve_scope(self.args())

    def test_rejects_partial_or_conflicting_legacy_scope_flags(self):
        """Require the complete signed bundle and forbid mixed scope authority."""
        with self.assertRaises(ValueError):
            resolve_scope(self.args(origin_public_key=None))
        with self.assertRaises(ValueError):
            resolve_scope(self.args(workspace="legacy"))
        with self.assertRaises(ValueError):
            resolve_scope(self.args(allow_operation="rec:"))
        with self.assertRaises(ValueError):
            resolve_scope(self.args(scope_uses=2))
        with self.assertRaises(ValueError):
            origin_scope_from_args(self.args(session_nonce=None))

    def test_legacy_scope_resolution_remains_unchanged(self):
        """Keep unsigned CLI scope available for existing lab smokes."""
        legacy = self.args(
            origin_grant=None, origin_public_key=None, session_nonce=None,
            workspace="ws-legacy", allow_operation="rec:", scope_prefix=True,
            scope_uses=1, scope_ttl=30,
        )
        config, metadata = resolve_scope(legacy)
        self.assertEqual(config.workspace, "ws-legacy")
        self.assertEqual(config.operation, "rec:")
        self.assertTrue(config.prefix)
        self.assertIsNone(config.deadline_ns)
        self.assertIsNone(metadata)


if __name__ == "__main__":
    unittest.main()
