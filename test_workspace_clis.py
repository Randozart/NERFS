# SPDX-License-Identifier: GPL-2.0-only
"""Exercise installed trust and audit operator command-line interfaces."""

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

import workspace_audit as audit
import workspace_audit_cli as audit_cli
import workspace_origin as origin
import workspace_trust as trust
import workspace_trust_cli as trust_cli


def invoke(module, arguments):
    """Run one CLI main and capture return code, stdout and stderr."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = module.main(arguments)
    return status, stdout.getvalue(), stderr.getvalue()


def sample(index):
    """Build one valid synthetic audit record."""
    return {
        "timestamp_ns": index,
        "event": "grant",
        "decision": "allowed",
        "workspace_id": "ws-cli",
        "operation": "op",
    }


class TrustCliTests(unittest.TestCase):
    """Drive key generation, enrollment, listing, revocation and grant checks."""

    def setUp(self):
        """Create one disposable operator directory."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = self.root / "trust.json"

    def test_keygen_enroll_list_revoke_and_verify_grant(self):
        """Operate the trust store without shell glue and reject revoked grants."""
        private, public = self.root / "launcher.pem", self.root / "launcher.pub"
        status, output, error = invoke(
            trust_cli, ["keygen", str(private), str(public)],
        )
        self.assertEqual((status, error), (0, ""))
        launcher_id = output.strip()
        self.assertEqual(launcher_id, origin.public_key_id(public))
        status, output, _error = invoke(
            trust_cli, ["enroll", str(self.store), str(public)],
        )
        self.assertEqual((status, output.strip()), (0, launcher_id))
        status, output, _error = invoke(
            trust_cli, ["list", str(self.store), "--json"],
        )
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["keys"][0]["status"], "active")
        status, output, _error = invoke(trust_cli, ["list", str(self.store)])
        self.assertIn(f"{launcher_id}\tactive", output)
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        nonce = "12" * 32
        grant = origin.OriginGrant(
            workspace="ws-cli", operation="rec:", prefix=True, uses=1,
            client_uid=1001, session_id="sess-cli", session_nonce=nonce,
            issued_ns=now_ns, deadline_ns=now_ns + 60_000_000_000,
            launcher_id=launcher_id,
        )
        record = origin.sign_grant(grant, private, public)
        grant_path = self.root / "grant.json"
        origin.save_signed_grant(record, grant_path)
        status, output, _error = invoke(trust_cli, [
            "verify-grant", str(self.store), str(grant_path),
            "--nonce", nonce, "--client-uid", "1001",
        ])
        self.assertEqual(status, 0)
        self.assertIn("verified", output)
        status, output, _error = invoke(
            trust_cli, ["revoke", str(self.store), launcher_id],
        )
        self.assertEqual(status, 0)
        self.assertIn("revoked", output)
        status, _output, error = invoke(trust_cli, [
            "verify-grant", str(self.store), str(grant_path),
            "--nonce", nonce, "--client-uid", "1001",
        ])
        self.assertEqual(status, 1)
        self.assertIn("revoked", error)


class AuditCliTests(unittest.TestCase):
    """Drive audit head, genesis, update, verification and chain checks."""

    def setUp(self):
        """Create one keypair, trust store, audit log and checkpoint path."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.private = self.root / "audit.pem"
        self.public = self.root / "audit.pub"
        self.launcher_id = origin.generate_keypair(self.private, self.public)
        self.store = self.root / "trust.json"
        trust.enroll_public_key(self.store, self.public)
        self.log_path = self.root / "audit.jsonl"
        self.checkpoint = self.root / "checkpoint.json"

    def signer_args(self):
        """Return shared CLI arguments for one checkpoint signer."""
        return [
            "--log-id", "ws-cli",
            "--signing-key", str(self.private),
            "--public-key", str(self.public),
        ]

    def test_init_checkpoint_verify_and_truncation_rejection(self):
        """Initialize, append, checkpoint, verify and reject a rolled-back log."""
        status, output, _error = invoke(audit_cli, [
            "init", str(self.log_path), "--checkpoint", str(self.checkpoint),
            *self.signer_args(),
        ])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["entry_count"], 0)
        log = audit.AuditLog(self.log_path)
        log.append(sample(1))
        log.append(sample(2))
        status, output, _error = invoke(audit_cli, [
            "checkpoint", str(self.log_path), "--checkpoint", str(self.checkpoint),
            *self.signer_args(),
        ])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["entry_count"], 2)
        status, output, _error = invoke(audit_cli, [
            "verify", str(self.log_path), "--checkpoint", str(self.checkpoint),
            "--trust-store", str(self.store), "--log-id", "ws-cli",
        ])
        self.assertEqual(status, 0)
        summary = json.loads(output)
        self.assertTrue(summary["verified"])
        self.assertEqual(summary["log_records"], 2)
        status, output, _error = invoke(audit_cli, ["head", str(self.log_path)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["entry_count"], 2)
        head = json.loads(output)["chain_head"]
        status, _output, _error = invoke(audit_cli, [
            "verify-chain", str(self.log_path), "--expected-head", head,
        ])
        self.assertEqual(status, 0)
        status, _output, error = invoke(audit_cli, [
            "verify-chain", str(self.log_path), "--expected-head", "f" * 64,
        ])
        self.assertEqual(status, 1)
        self.assertIn("head mismatch", error)
        first_line = self.log_path.read_bytes().splitlines(keepends=True)[0]
        self.log_path.write_bytes(first_line)
        self.log_path.chmod(0o600)
        status, _output, error = invoke(audit_cli, [
            "verify", str(self.log_path), "--checkpoint", str(self.checkpoint),
            "--public-key", str(self.public), "--log-id", "ws-cli",
        ])
        self.assertEqual(status, 1)
        self.assertIn("shorter", error)

    def test_init_rejects_existing_or_nonempty_and_verify_requires_anchor(self):
        """Refuse unsafe initialization and missing verification anchors."""
        audit.initialize_checkpoint(
            self.log_path, self.checkpoint,
            audit.CheckpointSigner("ws-cli", self.private, self.public),
        )
        status, _output, error = invoke(audit_cli, [
            "init", str(self.log_path), "--checkpoint", str(self.checkpoint),
            *self.signer_args(),
        ])
        self.assertEqual(status, 1)
        self.assertIn("already exists", error)
        status, _output, error = invoke(audit_cli, [
            "verify", str(self.log_path), "--checkpoint", str(self.checkpoint),
        ])
        self.assertEqual(status, 1)
        self.assertIn("choose exactly one", error)


if __name__ == "__main__":
    unittest.main()
