# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signed audit checkpoints and chain-prefix rollback detection."""

import dataclasses
import stat
import tempfile
import unittest
from pathlib import Path

import workspace_audit as audit
import workspace_origin as origin


def record(index):
    """Build one valid synthetic audit record."""
    return {
        "timestamp_ns": index,
        "event": "grant",
        "decision": "allowed",
        "workspace_id": "ws-checkpoint",
        "operation": "op",
    }


class CheckpointFixture(unittest.TestCase):
    """Provide a disposable log, keypair and checkpoint signer."""

    @classmethod
    def setUpClass(cls):
        """Generate one reusable Ed25519 signer and a second rotation key."""
        cls._keys = tempfile.TemporaryDirectory(prefix="nerfs-checkpoint-keys-")
        cls.addClassCleanup(cls._keys.cleanup)
        root = Path(cls._keys.name)
        cls.private = root / "signer.pem"
        cls.public = root / "signer.pub"
        cls.signer_id = origin.generate_keypair(cls.private, cls.public)
        cls.other_private = root / "other.pem"
        cls.other_public = root / "other.pub"
        origin.generate_keypair(cls.other_private, cls.other_public)

    def setUp(self):
        """Create one fresh disposable audit and checkpoint directory."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log_path = self.root / "audit.jsonl"
        self.checkpoint_path = self.root / "checkpoint.json"
        self.log = audit.AuditLog(self.log_path)
        self.signer = audit.CheckpointSigner(
            "ws-checkpoint", self.private, self.public,
        )

    def append(self, count):
        """Append count valid records and return them."""
        return [
            self.log.append(record(index)) for index in range(count)
        ]


class CheckpointLifecycleTests(CheckpointFixture):
    """Test genesis, update, prefix, rollback and rotation behavior."""

    def test_initialize_genesis_and_refuse_nonempty_or_existing(self):
        """Create only one empty genesis checkpoint and never overwrite it."""
        checkpoint = audit.initialize_checkpoint(
            self.log_path, self.checkpoint_path, self.signer, now_ns=123,
        )
        self.assertEqual(checkpoint.entry_count, 0)
        self.assertEqual(checkpoint.chain_head, audit.GENESIS_HASH)
        self.assertEqual(checkpoint.issued_ns, 123)
        self.assertEqual(checkpoint.signer_id, self.signer_id)
        self.assertEqual(stat.S_IMODE(self.checkpoint_path.stat().st_mode), 0o600)
        self.assertEqual(
            audit.verify_log_against_checkpoint(
                self.log_path, self.checkpoint_path, self.public,
                expected_log_id="ws-checkpoint",
            ),
            checkpoint,
        )
        with self.assertRaisesRegex(audit.CheckpointError, "already exists"):
            audit.initialize_checkpoint(
                self.log_path, self.checkpoint_path, self.signer,
            )
        self.append(1)
        second = self.root / "second.json"
        with self.assertRaisesRegex(audit.CheckpointError, "not empty"):
            audit.initialize_checkpoint(self.log_path, second, self.signer)

    def test_update_signs_new_head_and_detects_rollback(self):
        """Move forward across append while rejecting a shorter log copy."""
        audit.initialize_checkpoint(self.log_path, self.checkpoint_path, self.signer)
        records = self.append(3)
        checkpoint = audit.update_checkpoint(
            self.log_path, self.checkpoint_path, self.signer,
        )
        self.assertEqual(checkpoint.entry_count, 3)
        self.assertEqual(checkpoint.chain_head, records[-1]["record_hash"])
        longer = self.append(1)
        newer = audit.update_checkpoint(
            self.log_path, self.checkpoint_path, self.signer,
        )
        self.assertEqual(newer.entry_count, 4)
        self.assertEqual(newer.chain_head, longer[0]["record_hash"])
        truncated = self.root / "truncated.jsonl"
        raw = self.log_path.read_bytes().splitlines(keepends=True)[:2]
        truncated.write_bytes(b"".join(raw))
        truncated.chmod(0o600)
        with self.assertRaisesRegex(audit.CheckpointError, "shorter"):
            audit.verify_log_prefix(truncated, newer)
        original = self.log_path.read_bytes()
        self.log_path.write_bytes(b"".join(raw))
        self.log_path.chmod(0o600)
        with self.assertRaisesRegex(audit.CheckpointError, "shorter"):
            audit.update_checkpoint(self.log_path, self.checkpoint_path, self.signer)
        self.log_path.write_bytes(original)
        self.log_path.chmod(0o600)

    def test_tamper_wrong_key_label_and_rotation_are_explicit(self):
        """Reject changed checkpoint fields, labels, keys and unsafe files."""
        audit.initialize_checkpoint(self.log_path, self.checkpoint_path, self.signer)
        records = self.append(2)
        checkpoint = audit.update_checkpoint(
            self.log_path, self.checkpoint_path, self.signer,
        )
        changed = dataclasses.replace(checkpoint, entry_count=1)
        with self.assertRaisesRegex(audit.CheckpointError, "signature"):
            audit.verify_checkpoint(changed, self.public, "ws-checkpoint")
        with self.assertRaisesRegex(audit.CheckpointError, "log_id mismatch"):
            audit.verify_checkpoint(checkpoint, self.public, "other-log")
        with self.assertRaisesRegex(audit.CheckpointError, "signer_id"):
            audit.verify_checkpoint(checkpoint, self.other_public, "ws-checkpoint")
        rotated_signer = audit.CheckpointSigner(
            "ws-checkpoint", self.other_private, self.other_public,
        )
        rotated = audit.update_checkpoint(
            self.log_path, self.checkpoint_path, rotated_signer,
            previous_public_key_path=self.public,
        )
        self.assertNotEqual(rotated.signer_id, checkpoint.signer_id)
        self.assertEqual(rotated.chain_head, records[-1]["record_hash"])
        raw = self.checkpoint_path.read_text(encoding="ascii")
        self.checkpoint_path.write_text(raw + " ", encoding="ascii")
        with self.assertRaisesRegex(audit.CheckpointError, "not canonical"):
            audit.load_checkpoint(self.checkpoint_path)
        self.checkpoint_path.write_text(raw, encoding="ascii")
        self.checkpoint_path.chmod(0o644)
        with self.assertRaisesRegex(audit.CheckpointError, "owner-only"):
            audit.load_checkpoint(self.checkpoint_path)
        link = self.root / "checkpoint-link.json"
        self.checkpoint_path.chmod(0o600)
        link.symlink_to(self.checkpoint_path)
        with self.assertRaisesRegex(audit.CheckpointError, "owner-only regular"):
            audit.load_checkpoint(link)


class CheckpointMessageTests(CheckpointFixture):
    """Check domain-separated signing and log-prefix semantics."""

    def test_empty_checkpoint_accepts_later_append_but_not_non_genesis(self):
        """A genesis checkpoint permits new records but validates its own head."""
        checkpoint = audit.sign_checkpoint(self.log_path, self.signer, now_ns=10)
        self.assertEqual(audit.verify_log_prefix(self.log_path, checkpoint), 0)
        self.append(2)
        self.assertEqual(audit.verify_log_prefix(self.log_path, checkpoint), 2)
        bad = dataclasses.replace(checkpoint, chain_head="f" * 64)
        with self.assertRaisesRegex(audit.CheckpointError, "genesis"):
            audit.verify_log_prefix(self.log_path, bad)

    def test_signature_is_domain_separated_from_origin_grants(self):
        """A message signed without the audit domain must not verify as a checkpoint."""
        checkpoint = audit.sign_checkpoint(self.log_path, self.signer, now_ns=20)
        message = audit._canonical_bytes(audit._checkpoint_body(checkpoint))
        raw_signature = origin.sign_message(self.private, message)
        with self.assertRaisesRegex(audit.CheckpointError, "signature"):
            audit.verify_checkpoint(
                dataclasses.replace(checkpoint, signature=raw_signature.hex()),
                self.public,
            )


if __name__ == "__main__":
    unittest.main()
