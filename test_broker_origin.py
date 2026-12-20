# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signed broker origin verification, scope derivation and audit."""

import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import workspace_audit as audit
import workspace_origin as origin
import workspace_policy as policy
import workspace_scope as scope
import workspace_trust as trust
from workspace_broker import (
    Broker,
    ScopeConfig,
    launch_broker,
    now_ns,
    origin_scope_from_args,
    resolve_scope,
    verify_launch_audit_checkpoint,
    wait_for_origin_grant,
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

    def challenge_args(self, **overrides):
        """Build options for a broker-issued challenge handshake."""
        store = self.root / "trust.json"
        trust.enroll_public_key(store, self.public)
        challenge_path = self.root / "challenge.json"
        grant_path = self.root / "challenge-grant.json"
        fields = {
            "origin_grant": grant_path,
            "origin_public_key": None,
            "session_nonce": None,
            "trust_store": store,
            "session_id": "sess-challenge",
            "challenge_path": challenge_path,
            "client_uid": 100001,
            "workspace": None,
            "allow_operation": None,
            "scope_prefix": False,
            "scope_uses": 1,
            "scope_ttl": 60,
        }
        fields.update(overrides)
        return SimpleNamespace(**fields), store, challenge_path, grant_path

    def test_challenge_mode_issues_nonce_consumes_file_and_derives_scope(self):
        """Wait for the broker nonce, accept an enrolled grant and consume it."""
        args, _store, challenge_path, grant_path = self.challenge_args()
        finished = []

        def sign_challenge():
            """Sign exactly the challenge written by the broker."""
            deadline = time.monotonic() + 5
            while not challenge_path.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            challenge = trust.load_challenge(challenge_path)
            issued = now_ns()
            grant = origin.OriginGrant(
                workspace="ws-challenge",
                operation="read:",
                prefix=True,
                uses=3,
                client_uid=challenge.client_uid,
                session_id=challenge.session_id,
                session_nonce=challenge.nonce,
                issued_ns=issued,
                deadline_ns=issued + 60_000_000_000,
                launcher_id=self.launcher_id,
            )
            record = origin.sign_grant(grant, self.private, self.public)
            origin.save_signed_grant(record, grant_path)
            finished.append(challenge.nonce)

        worker = threading.Thread(target=sign_challenge, daemon=True)
        worker.start()
        config, metadata = resolve_scope(args)
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(finished), 1)
        self.assertEqual(config.workspace, "ws-challenge")
        self.assertEqual(config.operation, "read:")
        self.assertTrue(config.prefix)
        self.assertEqual(config.uses, 3)
        self.assertEqual(metadata["session_id"], "sess-challenge")
        self.assertEqual(metadata["session_nonce"], finished[0])
        self.assertEqual(metadata["launcher_id"], self.launcher_id)
        self.assertFalse(challenge_path.exists())
        self.assertTrue(grant_path.is_file())
        with self.assertRaises(trust.TrustError):
            trust.load_challenge(challenge_path)

    def test_challenge_mode_rejects_bad_grant_and_discards_challenge(self):
        """Delete the challenge and fail before binding when verification fails."""
        args, _store, challenge_path, grant_path = self.challenge_args()
        origin.save_signed_grant(self.record, grant_path)
        with self.assertRaises(trust.TrustError):
            resolve_scope(args)
        self.assertFalse(challenge_path.exists())

    def test_challenge_wait_honors_expired_deadline(self):
        """Never wait past a challenge deadline when no grant arrives."""
        missing = self.root / "missing-grant.json"
        moments = iter((0, 50))
        with self.assertRaisesRegex(ValueError, "expired"):
            wait_for_origin_grant(
                missing, 50, clock=lambda: next(moments), sleep=lambda _: None,
            )

    def test_audit_checkpoint_blocks_launch_after_log_rollback(self):
        """Verify a pinned checkpoint with public key or trust store before sockets."""
        log_path = self.root / "audit.jsonl"
        log = audit.AuditLog(log_path)
        log.append({"timestamp_ns": 1, "event": "grant", "decision": "allowed",
                    "workspace_id": "ws-origin", "operation": "rec:"})
        log.append({"timestamp_ns": 2, "event": "disconnect", "decision": "recorded",
                    "workspace_id": "ws-origin"})
        checkpoint_path = self.root / "checkpoint.json"
        signer = audit.CheckpointSigner("ws-origin", self.private, self.public)
        audit.update_checkpoint(log_path, checkpoint_path, signer)
        scope_config = ScopeConfig("ws-origin", "rec:", 60_000_000_000)
        args = SimpleNamespace(
            audit_log=log_path, audit_checkpoint=checkpoint_path,
            audit_public_key=self.public, audit_log_id=None, trust_store=None,
        )
        verify_launch_audit_checkpoint(args, scope_config)
        store = self.root / "trust-revoked.json"
        trust.enroll_public_key(store, self.public)
        trust.revoke_trusted_key(store, self.launcher_id)
        trusted_args = SimpleNamespace(
            audit_log=log_path, audit_checkpoint=checkpoint_path,
            audit_public_key=None, audit_log_id=None, trust_store=store,
        )
        verify_launch_audit_checkpoint(trusted_args, scope_config)
        lines = log_path.read_bytes().splitlines(keepends=True)
        log_path.write_bytes(lines[0])
        log_path.chmod(0o600)
        with self.assertRaises(audit.CheckpointError):
            verify_launch_audit_checkpoint(args, scope_config)

    def test_trust_store_audit_requires_checkpoint(self):
        """Reject a verified session that would write an unpinned audit log."""
        store = self.root / "trust-audit.json"
        trust.enroll_public_key(store, self.public)
        args = SimpleNamespace(
            trust_store=store, session_token_file=self.root / "token",
            audit_log=self.root / "audit.jsonl", audit_checkpoint=None,
        )
        with self.assertRaisesRegex(ValueError, "audit-checkpoint"):
            launch_broker(args, self.root)

    def test_trust_store_launch_requires_session_token_file(self):
        """Reject a challenge broker before it can bind without capability binding."""
        args, _store, _challenge, _grant = self.challenge_args()
        args.session_token_file = None
        args.audit_log = None
        with self.assertRaisesRegex(ValueError, "session-token-file"):
            launch_broker(args, self.root)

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
