# SPDX-License-Identifier: GPL-2.0-only
"""Exercise enrolled Ed25519 trust stores and broker challenge binding."""

import stat
import tempfile
import unittest
from pathlib import Path

import workspace_origin as origin
import workspace_trust as trust

NOW = 1_000_000
TTL = 60_000


class TrustFixture(unittest.TestCase):
    """Provide a disposable keypair, signed grant and trust store."""

    @classmethod
    def setUpClass(cls):
        """Generate reusable keypairs outside each test's store directory."""
        cls._key_work = tempfile.TemporaryDirectory(prefix="nerfs-trust-key-fixture-")
        cls.addClassCleanup(cls._key_work.cleanup)
        root = Path(cls._key_work.name)
        cls.private = root / "launcher.pem"
        cls.public = root / "launcher.pub"
        cls.launcher_id = origin.generate_keypair(cls.private, cls.public)
        cls.other_private = root / "other.pem"
        cls.other_public = root / "other.pub"
        cls.other_id = origin.generate_keypair(cls.other_private, cls.other_public)

    def setUp(self):
        """Create one fresh private store directory per test."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = self.root / "trust.json"

    def grant_for(self, **overrides):
        """Sign one grant with challenge-compatible defaults and overrides."""
        options = {
            "launcher_id": self.launcher_id,
            "workspace": "ws-trust",
            "operation": "read:",
            "prefix": True,
            "uses": 2,
            "client_uid": 1001,
            "session_id": "sess-challenge",
            "nonce": "ab" * 32,
            "issued": NOW,
            "deadline": None,
            "private": self.private,
            "public": self.public,
        }
        unknown = set(overrides) - set(options)
        if unknown:
            raise TypeError(f"unknown grant overrides: {sorted(unknown)}")
        options.update(overrides)
        issued = options["issued"]
        deadline = (
            issued + TTL if options["deadline"] is None else options["deadline"]
        )
        grant = origin.OriginGrant(
            workspace=options["workspace"],
            operation=options["operation"],
            prefix=options["prefix"],
            uses=options["uses"],
            client_uid=options["client_uid"],
            session_id=options["session_id"],
            session_nonce=options["nonce"],
            issued_ns=issued,
            deadline_ns=deadline,
            launcher_id=options["launcher_id"],
        )
        return origin.sign_grant(
            grant,
            options["private"],
            options["public"],
        )


class TrustStoreTests(TrustFixture):
    """Verify enrollment, revocation, schema and key-file safety."""

    def test_enroll_load_verify_and_reject_tamper(self):
        """Enroll one key, verify a signed grant and reject changed fields."""
        launcher_id = trust.enroll_public_key(self.store, self.public)
        self.assertEqual(launcher_id, self.launcher_id)
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o600)
        loaded = trust.load_trust_store(self.store)
        self.assertEqual(loaded["version"], 1)
        self.assertEqual(loaded["keys"][0]["launcher_id"], self.launcher_id)
        self.assertEqual(loaded["keys"][0]["status"], "active")
        record = self.grant_for()
        grant = trust.verify_grant_against_store(
            record, self.store, NOW, expected_nonce="ab" * 32,
            expected_client_uid=1001,
        )
        self.assertEqual(grant.launcher_id, self.launcher_id)
        tampered = dict(record, operation="other:")
        with self.assertRaises(trust.TrustError):
            trust.verify_grant_against_store(tampered, self.store, NOW)

    def test_revoke_rotation_and_replace(self):
        """Revoke a key, enroll another, and explicitly replace a key entry."""
        trust.enroll_public_key(self.store, self.public)
        first = self.grant_for()
        trust.revoke_trusted_key(self.store, self.launcher_id)
        with self.assertRaisesRegex(trust.TrustError, "revoked"):
            trust.verify_grant_against_store(first, self.store, NOW)
        with self.assertRaisesRegex(trust.TrustError, "already enrolled"):
            trust.enroll_public_key(self.store, self.public)
        trust.enroll_public_key(self.store, self.public, replace=True)
        self.assertEqual(
            trust.verify_grant_against_store(first, self.store, NOW).launcher_id,
            self.launcher_id,
        )
        trust.enroll_public_key(self.store, self.other_public)
        second = self.grant_for(
            launcher_id=self.other_id, private=self.other_private,
            public=self.other_public,
        )
        self.assertEqual(
            trust.verify_grant_against_store(second, self.store, NOW).launcher_id,
            self.other_id,
        )
        with self.assertRaisesRegex(trust.TrustError, "not enrolled"):
            trust.revoke_trusted_key(self.store, "f" * 64)

    def test_unenrolled_and_invalid_key_files_fail_closed(self):
        """Reject unenrolled launchers, invalid PEM and unsafe key files."""
        trust.enroll_public_key(self.store, self.public)
        unenrolled = self.grant_for(
            launcher_id=self.other_id, private=self.other_private,
            public=self.other_public,
        )
        with self.assertRaisesRegex(trust.TrustError, "not enrolled"):
            trust.verify_grant_against_store(unenrolled, self.store, NOW)
        bad = self.root / "bad.pub"
        bad.write_text("not a public key\n", encoding="ascii")
        with self.assertRaises(trust.TrustError):
            trust.enroll_public_key(self.store, bad)
        link = self.root / "linked.pub"
        link.symlink_to(self.public)
        with self.assertRaises(trust.TrustError):
            trust.enroll_public_key(self.store, link)

    def test_store_schema_permissions_canonical_and_symlinks(self):
        """Reject edits, duplicates, noncanonical JSON and unsafe store modes."""
        trust.enroll_public_key(self.store, self.public)
        original = self.store.read_text(encoding="ascii")
        self.store.chmod(0o644)
        with self.assertRaisesRegex(trust.TrustError, "mode 0600"):
            trust.load_trust_store(self.store)
        self.store.chmod(0o600)
        self.store.write_text(original.replace("{", "{ ", 1), encoding="ascii")
        with self.assertRaisesRegex(trust.TrustError, "not canonical"):
            trust.load_trust_store(self.store)
        self.store.write_text(original, encoding="ascii")
        tampered = original.replace(self.launcher_id, self.other_id, 1)
        self.store.write_text(tampered, encoding="ascii")
        with self.assertRaises(trust.TrustError):
            trust.load_trust_store(self.store)
        self.store.write_text(
            '{"version":1,"keys":[{"launcher_id":"' + self.launcher_id
            + '","public_key":"bad","status":"active"}]}\n',
            encoding="ascii",
        )
        with self.assertRaises(trust.TrustError):
            trust.load_trust_store(self.store)
        link = self.root / "trust-link"
        link.symlink_to(self.store)
        with self.assertRaises(trust.TrustError):
            trust.load_trust_store(link)

    def test_invalid_existing_store_is_not_overwritten(self):
        """Refuse to replace a corrupt or foreign trust store during enrollment."""
        self.store.write_text("not json\n", encoding="ascii")
        self.store.chmod(0o600)
        with self.assertRaises(trust.TrustError):
            trust.enroll_public_key(self.store, self.public)
        self.assertEqual(self.store.read_text(encoding="ascii"), "not json\n")


class ChallengeTests(TrustFixture):
    """Verify broker challenge files, freshness and grant binding."""

    def setUp(self):
        """Enroll the fixture launcher before challenge tests."""
        super().setUp()
        trust.enroll_public_key(self.store, self.public)
        self.challenge = trust.new_challenge("sess-challenge", 1001, NOW, TTL)

    def test_challenge_roundtrip_and_bound_verification(self):
        """Persist a challenge and verify a grant bound to its nonce/session/UID."""
        path = self.root / "challenge.json"
        trust.save_challenge(self.challenge, path)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        loaded = trust.load_challenge(path)
        self.assertEqual(loaded, self.challenge)
        record = self.grant_for(
            session_id=self.challenge.session_id,
            nonce=self.challenge.nonce,
            client_uid=self.challenge.client_uid,
            issued=NOW + 1,
        )
        grant = trust.verify_grant_for_challenge(record, self.store, loaded, NOW + 2)
        self.assertEqual(grant.session_id, self.challenge.session_id)

    def test_challenge_rejects_wrong_session_nonce_uid_and_time(self):
        """Reject session, nonce, UID, issuance and freshness mismatches."""
        base = self.grant_for(
            session_id=self.challenge.session_id,
            nonce=self.challenge.nonce,
            client_uid=self.challenge.client_uid,
            issued=NOW + 1,
        )
        wrong_session = self.grant_for(
            session_id="other-session", nonce=self.challenge.nonce,
            client_uid=self.challenge.client_uid, issued=NOW + 1,
        )
        wrong_nonce = self.grant_for(
            session_id=self.challenge.session_id, nonce="cd" * 32,
            client_uid=self.challenge.client_uid, issued=NOW + 1,
        )
        wrong_uid = self.grant_for(
            session_id=self.challenge.session_id, nonce=self.challenge.nonce,
            client_uid=1002, issued=NOW + 1,
        )
        early = self.grant_for(
            session_id=self.challenge.session_id, nonce=self.challenge.nonce,
            client_uid=self.challenge.client_uid, issued=NOW - 1,
        )
        for record in (wrong_session, wrong_nonce, wrong_uid):
            with self.subTest(record=record["session_id"]), self.assertRaises(trust.TrustError):
                trust.verify_grant_for_challenge(record, self.store, self.challenge, NOW + 2)
        with self.assertRaisesRegex(trust.TrustError, "predates"):
            trust.verify_grant_for_challenge(early, self.store, self.challenge, NOW + 2)
        self.assertEqual(
            trust.verify_grant_for_challenge(base, self.store, self.challenge, NOW + 2).session_id,
            self.challenge.session_id,
        )
        with self.assertRaisesRegex(trust.TrustError, "expired"):
            trust.verify_grant_for_challenge(base, self.store, self.challenge, NOW + TTL)

    def test_challenge_file_validation_and_bounds(self):
        """Reject bad challenge inputs and tampered or unsafe challenge files."""
        for args in (
            ("", 1, NOW, TTL),
            ("x" * 129, 1, NOW, TTL),
            ("sess", True, NOW, TTL),
            ("sess", -1, NOW, TTL),
            ("sess", 1, -1, TTL),
            ("sess", 1, NOW, 0),
            ("sess", 1, NOW, origin.MAX_TTL_NS + 1),
        ):
            with self.subTest(args=args), self.assertRaises((trust.TrustError, ValueError, TypeError)):
                trust.new_challenge(*args)
        path = self.root / "challenge.json"
        trust.save_challenge(self.challenge, path)
        raw = path.read_text(encoding="ascii")
        path.write_text(raw.replace("{", "{ ", 1), encoding="ascii")
        with self.assertRaisesRegex(trust.TrustError, "not canonical"):
            trust.load_challenge(path)
        path.write_text(raw, encoding="ascii")
        path.chmod(0o644)
        with self.assertRaises(trust.TrustError):
            trust.load_challenge(path)
        link = self.root / "challenge-link"
        link.symlink_to(path)
        with self.assertRaises(trust.TrustError):
            trust.load_challenge(link)

    def test_consume_challenge_is_exact_and_single_use(self):
        """Consume only the expected challenge and reject a second consumption."""
        path = self.root / "challenge.json"
        trust.save_challenge(self.challenge, path)
        with self.assertRaisesRegex(trust.TrustError, "changed"):
            trust.consume_challenge(path, trust.new_challenge("other", 1001, NOW, TTL))
        self.assertTrue(path.exists())
        self.assertEqual(trust.consume_challenge(path, self.challenge), self.challenge)
        self.assertFalse(path.exists())
        with self.assertRaises(trust.TrustError):
            trust.consume_challenge(path, self.challenge)

    def test_challenge_replay_fails_after_expiry_or_new_nonce(self):
        """A grant for one challenge cannot satisfy a later challenge."""
        record = self.grant_for(
            session_id=self.challenge.session_id,
            nonce=self.challenge.nonce,
            client_uid=self.challenge.client_uid,
            issued=NOW + 1,
        )
        later = trust.new_challenge("sess-challenge", 1001, NOW + TTL, TTL)
        with self.assertRaises(trust.TrustError):
            trust.verify_grant_for_challenge(record, self.store, later, NOW + TTL + 1)


if __name__ == "__main__":
    unittest.main()
