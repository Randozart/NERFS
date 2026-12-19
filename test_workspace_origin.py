# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Briev origin policy and real OpenSSL Ed25519 grant signing."""

import json
import stat
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

import workspace_origin as origin

NOW = 10_000
TTL = 60_000


def sample_grant(launcher_id, **overrides):
    """Build one valid origin grant while keeping signed bounds explicit."""
    grant = origin.OriginGrant(
        workspace="ws-origin",
        operation="rec:",
        prefix=True,
        uses=3,
        client_uid=1001,
        session_id="sess-origin",
        session_nonce="ab" * 32,
        issued_ns=NOW,
        deadline_ns=NOW + TTL,
        launcher_id=launcher_id,
    )
    return replace(grant, **overrides) if overrides else grant


def make_fixture(cls):
    """Create reusable Ed25519 keys and one signed grant per test class."""
    cls._work = tempfile.TemporaryDirectory(prefix="nerfs-origin-tests-")
    cls.addClassCleanup(cls._work.cleanup)
    cls.root = Path(cls._work.name)
    cls.private = cls.root / "private.pem"
    cls.public = cls.root / "public.pem"
    cls.launcher_id = origin.generate_keypair(cls.private, cls.public)
    cls.other_private = cls.root / "other-private.pem"
    cls.other_public = cls.root / "other-public.pem"
    cls.other_id = origin.generate_keypair(cls.other_private, cls.other_public)
    cls.grant = sample_grant(cls.launcher_id)
    cls.record = origin.sign_grant(cls.grant, cls.private, cls.public)


class OriginGrantTests(unittest.TestCase):
    """Verify key publication, signatures and grant field contracts."""

    @classmethod
    def setUpClass(cls):
        """Create the shared key and grant fixture."""
        make_fixture(cls)

    def test_keygen_permissions_fingerprint_and_no_overwrite(self):
        """Generate owner-only private keys, public keys and stable key ids."""
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.public.stat().st_mode), 0o644)
        self.assertEqual(len(self.launcher_id), 64)
        self.assertEqual(self.launcher_id, origin.public_key_id(self.public))
        self.assertNotEqual(self.launcher_id, self.other_id)
        self.assertRegex(self.launcher_id, r"\A[0-9a-f]{64}\Z")
        original = self.private.read_bytes()
        with self.assertRaises(origin.OriginError):
            origin.generate_keypair(self.private, self.root / "unused.pem")
        self.assertEqual(self.private.read_bytes(), original)
        same = self.root / "same.pem"
        with self.assertRaises(origin.OriginError):
            origin.generate_keypair(same, same)
        missing = self.root / "missing" / "private.pem"
        with self.assertRaises(origin.OriginError):
            origin.generate_keypair(missing, self.root / "missing-public.pem")

    def test_keygen_refuses_symlink_destination(self):
        """Never follow an existing symlink while publishing new keys."""
        link = self.root / "key-link"
        link.symlink_to(self.other_public)
        with self.assertRaises(origin.OriginError):
            origin.generate_keypair(link, self.root / "new-public.pem")
        self.assertTrue(link.is_symlink())

    def test_sign_and_verify_roundtrip_and_canonical_message(self):
        """Produce one deterministic signed record with exact covered fields."""
        self.assertEqual(set(self.record), origin.RECORD_FIELDS)
        self.assertEqual(len(self.record["signature"]), 128)
        self.assertRegex(self.record["signature"], r"\A[0-9a-f]{128}\Z")
        self.assertEqual(self.record["launcher_id"], self.launcher_id)
        message = origin.canonical_grant_bytes(self.grant)
        parsed = json.loads(message.decode("ascii"))
        self.assertEqual(set(parsed), set(origin.GRANT_FIELDS))
        self.assertNotIn("signature", parsed)
        self.assertEqual(message, json.dumps(
            parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii"))
        verified = origin.verify_grant(
            self.record, self.public, now_ns=NOW,
            expected_nonce="ab" * 32, expected_client_uid=1001,
        )
        self.assertEqual(verified, self.grant)
        self.assertEqual(
            origin.verify_grant(self.record, self.public, now_ns=NOW + TTL - 1),
            self.grant,
        )
        with self.assertRaisesRegex(origin.OriginError, "expired or not yet valid"):
            origin.verify_grant(self.record, self.public, now_ns=NOW + TTL)
        with self.assertRaisesRegex(origin.OriginError, "expired or not yet valid"):
            origin.verify_grant(self.record, self.public, now_ns=NOW - 1)
        with self.assertRaises(origin.OriginError):
            origin.verify_grant(self.record, self.public, now_ns=-1)

    def test_unicode_identifiers_roundtrip(self):
        """Canonical JSON escapes valid Unicode without weakening verification."""
        grant = sample_grant(
            self.launcher_id,
            workspace="ws-🐎",
            operation="rec:é",
            session_id="sess-β",
        )
        record = origin.sign_grant(grant, self.private, self.public)
        self.assertEqual(
            origin.verify_grant(record, self.public, now_ns=NOW), grant
        )
        self.assertIn(b"\\ud83d\\udc0e", origin.canonical_grant_bytes(grant))

    def test_tampering_every_signed_field_is_rejected(self):
        """Changing any covered semantic field invalidates the signature."""
        mutations = {
            "version": 2,
            "workspace": "ws-other",
            "operation": "rec:x",
            "prefix": False,
            "uses": 2,
            "client_uid": 1002,
            "session_id": "sess-other",
            "session_nonce": "cd" * 32,
            "issued_ns": NOW - 1,
            "deadline_ns": NOW + TTL + 1,
            "launcher_id": self.other_id,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                tampered = dict(self.record)
                tampered[field] = value
                with self.assertRaises(origin.OriginError):
                    origin.verify_grant(tampered, self.public, now_ns=NOW)

    def test_signature_bit_flip_and_wrong_public_key(self):
        """Reject a modified signature and a different key with matching id."""
        tampered = dict(self.record)
        tampered["signature"] = tampered["signature"][:-1] + (
            "0" if tampered["signature"][-1] != "0" else "1"
        )
        with self.assertRaisesRegex(origin.OriginError, "signature is invalid"):
            origin.verify_grant(tampered, self.public, now_ns=NOW)
        rekeyed = dict(self.record)
        rekeyed["launcher_id"] = self.other_id
        with self.assertRaisesRegex(origin.OriginError, "signature is invalid"):
            origin.verify_grant(rekeyed, self.other_public, now_ns=NOW)
        with self.assertRaisesRegex(origin.OriginError, "does not match public key"):
            origin.verify_grant(self.record, self.other_public, now_ns=NOW)

    def test_signing_requires_matching_keypair_and_owner_only_private_file(self):
        """Refuse mismatched keys and private keys readable by others."""
        wrong_key = sample_grant(self.other_id)
        with self.assertRaisesRegex(origin.OriginError, "does not match"):
            origin.sign_grant(wrong_key, self.private, self.public)
        mismatched = sample_grant(self.other_id)
        with self.assertRaisesRegex(origin.OriginError, "private key does not match"):
            origin.sign_grant(mismatched, self.private, self.other_public)
        exposed = self.root / "exposed.pem"
        exposed.write_bytes(self.private.read_bytes())
        exposed.chmod(0o644)
        with self.assertRaisesRegex(origin.OriginError, "owner-only"):
            origin.sign_grant(self.grant, exposed, self.public)
        key_link = self.root / "private-link.pem"
        key_link.symlink_to(self.private)
        with self.assertRaisesRegex(origin.OriginError, "regular file"):
            origin.sign_grant(self.grant, key_link, self.public)

    def test_public_key_must_be_ed25519_regular_file(self):
        """Reject malformed, non-Ed25519 and symlink public keys."""
        x25519 = self.root / "x25519.pem"
        x_public = self.root / "x25519-public.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "X25519", "-out", str(x25519)],
            check=True, timeout=10,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(x25519), "-pubout", "-out", str(x_public)],
            check=True, timeout=10,
        )
        with self.assertRaisesRegex(origin.OriginError, "Ed25519"):
            origin.public_key_id(x_public)
        garbage = self.root / "garbage.pem"
        garbage.write_bytes(b"not a public key\n")
        with self.assertRaises(origin.OriginError):
            origin.public_key_id(garbage)
        public_link = self.root / "public-link.pem"
        public_link.symlink_to(self.public)
        with self.assertRaisesRegex(origin.OriginError, "regular file"):
            origin.public_key_id(public_link)

    def _assert_invalid_grant(self, **overrides):
        """Canonicalization must reject one invalid grant value."""
        grant = replace(sample_grant(self.launcher_id), **overrides)
        with self.assertRaises(origin.OriginError):
            origin.canonical_grant_bytes(grant)

    def test_grant_value_bounds(self):
        """Briev enforces version, use, UID, text, time and hex bounds."""
        invalid = {
            "version": 2,
            "uses": 0,
            "client_uid": -1,
            "issued_ns": -1,
            "session_nonce": "AB" * 32,
            "launcher_id": "ab" * 31,
        }
        for field, value in invalid.items():
            with self.subTest(field=field):
                self._assert_invalid_grant(**{field: value})
        for overrides in (
            {"uses": 1025},
            {"client_uid": 4294967295},
            {"workspace": "w" * 129},
            {"operation": "o" * 129},
            {"deadline_ns": NOW},
            {"deadline_ns": NOW + origin.MAX_TTL_NS + 1},
        ):
            with self.subTest(overrides=overrides):
                self._assert_invalid_grant(**overrides)
        extreme = sample_grant(
            self.launcher_id,
            client_uid=4294967294,
            uses=origin.MAX_USES,
            issued_ns=9223285636854775807,
            deadline_ns=9223372036854775807,
        )
        self.assertTrue(origin.canonical_grant_bytes(extreme))

    def test_grant_type_strictness(self):
        """Python booleans, numbers and strings cannot cross grant field types."""
        for field, value in (
            ("prefix", 1), ("uses", True), ("client_uid", "1001"),
            ("workspace", 7), ("version", False),
        ):
            with self.subTest(field=field, value=value):
                grant = replace(sample_grant(self.launcher_id), **{field: value})
                with self.assertRaises(TypeError):
                    origin.canonical_grant_bytes(grant)

class OriginFileTests(unittest.TestCase):
    """Verify file, JSON, C-ABI and environmental failure handling."""

    @classmethod
    def setUpClass(cls):
        """Create the shared key and grant fixture."""
        make_fixture(cls)

    def test_malformed_records_and_bindings_are_rejected(self):
        """Strict shape, JSON types, hex and expected-session bindings fail closed."""
        with self.assertRaises(TypeError):
            origin.verify_grant([], self.public, now_ns=NOW)
        for missing in ("workspace", "signature"):
            with self.subTest(missing=missing):
                record = dict(self.record)
                del record[missing]
                with self.assertRaises(origin.OriginError):
                    origin.verify_grant(record, self.public, now_ns=NOW)
        extra = dict(self.record)
        extra["extra"] = True
        with self.assertRaises(origin.OriginError):
            origin.verify_grant(extra, self.public, now_ns=NOW)
        for field, value in (
            ("uses", True), ("client_uid", "1001"), ("prefix", 1),
            ("version", True), ("signature", "0" * 126),
        ):
            with self.subTest(field=field):
                record = dict(self.record)
                record[field] = value
                with self.assertRaises(origin.OriginError):
                    origin.verify_grant(record, self.public, now_ns=NOW)
        with self.assertRaises(origin.OriginError):
            origin.verify_grant(
                self.record, self.public, now_ns=NOW, expected_nonce="cd" * 32
            )
        with self.assertRaises(origin.OriginError):
            origin.verify_grant(
                self.record, self.public, now_ns=NOW, expected_client_uid=1002
            )
        with self.assertRaises(TypeError):
            origin.verify_grant(
                self.record, self.public, now_ns=NOW, expected_client_uid=True
            )
        with self.assertRaises(origin.OriginError):
            origin.verify_grant(
                self.record, self.public, now_ns=NOW, expected_nonce="AB" * 32
            )
        with self.assertRaises(TypeError):
            origin.verify_grant(self.record, self.public, now_ns=NOW, expected_nonce=1)

    def test_save_and_load_canonical_owner_only_grant(self):
        """Persist canonical JSON atomically and validate inputs on load."""
        target = self.root / "grant.json"
        saved = origin.save_signed_grant(self.record, target)
        self.assertEqual(saved, self.record)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        raw = target.read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        expected = origin._canonical_json(self.record) + b"\n"
        self.assertEqual(raw, expected)
        self.assertEqual(origin.load_signed_grant(target), self.record)
        replacement = origin.sign_grant(
            sample_grant(self.launcher_id, uses=2), self.private, self.public
        )
        target.chmod(0o644)
        origin.save_signed_grant(replacement, target)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(origin.load_signed_grant(target), replacement)

    def test_save_rejects_symlink_and_malformed_record(self):
        """Never follow symlink destinations or persist invalid grant shapes."""
        victim = self.root / "victim.json"
        victim.write_bytes(b"unchanged\n")
        link = self.root / "grant-link.json"
        link.symlink_to(victim)
        with self.assertRaisesRegex(origin.OriginError, "regular file"):
            origin.save_signed_grant(self.record, link)
        self.assertEqual(victim.read_bytes(), b"unchanged\n")
        invalid = dict(self.record)
        invalid["signature"] = "zz" * 64
        missing_parent = self.root / "absent" / "grant.json"
        with self.assertRaises(origin.OriginError):
            origin.save_signed_grant(invalid, missing_parent)
        self.assertFalse(missing_parent.exists())

    def test_load_rejects_malformed_duplicate_oversized_and_symlink(self):
        """Reject corrupt JSON, duplicate fields, oversized files and symlinks."""
        malformed = self.root / "malformed.json"
        malformed.write_text("not json\n", encoding="ascii")
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(malformed)
        duplicate = self.root / "duplicate.json"
        text = origin._canonical_json(self.record).decode("ascii")
        duplicate.write_text(
            text.replace('"version":1', '"version":1,"version":1', 1) + "\n",
            encoding="ascii",
        )
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(duplicate)
        array = self.root / "array.json"
        array.write_text("[]\n", encoding="ascii")
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(array)
        huge = self.root / "huge.json"
        huge.write_bytes(b"{" + b" " * origin.MAX_GRANT_FILE_BYTES + b"}\n")
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(huge)
        invalid_utf8 = self.root / "invalid-utf8.json"
        invalid_utf8.write_bytes(b"\xff\n")
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(invalid_utf8)
        constant = self.root / "constant.json"
        constant.write_text('{"version":NaN}\n', encoding="ascii")
        with self.assertRaises(origin.OriginError):
            origin.load_signed_grant(constant)
        link = self.root / "load-link.json"
        link.symlink_to(self.root / "grant.json")
        with self.assertRaisesRegex(origin.OriginError, "regular file"):
            origin.load_signed_grant(link)

    def test_openssl_unavailable_or_timeout_fails_closed(self):
        """Convert missing executables and timeouts into OriginError."""
        with (
            mock.patch("workspace_origin.shutil.which", return_value=None),
            self.assertRaisesRegex(origin.OriginError, "openssl executable"),
        ):
            origin.public_key_id(self.public)
        timeout = subprocess.TimeoutExpired(["openssl"], timeout=1)
        with (
            mock.patch("workspace_origin.subprocess.run", side_effect=timeout),
            self.assertRaisesRegex(origin.OriginError, "did not complete"),
        ):
            origin.public_key_id(self.public)

    def test_briev_policy_helpers_cover_exact_boundaries(self):
        """Exercise the exported C ABI directly at arithmetic boundaries."""
        self.assertEqual(origin.MAX_USES, 1024)
        self.assertEqual(origin.MAX_TTL_NS, 86400000000000)
        self.assertEqual(origin._deadline_ok(0, 1, 1), 1)
        self.assertEqual(origin._deadline_ok(0, 1, 2), 0)
        self.assertEqual(origin._deadline_ok(-1, 1, 0), 0)
        self.assertEqual(origin._deadline_ok(0, 0, 0), 0)
        self.assertEqual(origin._deadline_ok(0, origin.MAX_TTL_NS + 1, origin.MAX_TTL_NS + 1), 0)
        self.assertEqual(origin._fields_valid(1, 1024, 4294967294, 0, 1), 1)
        self.assertEqual(origin._fields_valid(2, 1, 1, 0, 1), 0)
        self.assertEqual(origin._fields_valid(1, 0, 1, 0, 1), 0)
        self.assertEqual(origin._fields_valid(1, 1, -1, 0, 1), 0)
        self.assertEqual(origin._fields_valid(1, 1, 4294967295, 0, 1), 0)
        self.assertEqual(origin._fields_valid(1, 1, 1, 0, 0), 0)
        self.assertEqual(origin._live(5, 5, 6), 1)
        self.assertEqual(origin._live(6, 5, 6), 0)
        self.assertEqual(origin._live(4, 5, 6), 0)
        self.assertEqual(origin._live(-1, 0, 1), 0)
        self.assertEqual(origin._hex_exact(origin._encode_text("ab" * 32, "nonce"), 64), 1)
        self.assertEqual(origin._hex_exact(origin._encode_text("AB" * 32, "nonce"), 64), 0)
        self.assertEqual(origin._hex_exact(origin._encode_text("é" * 32, "nonce"), 64), 0)
        self.assertEqual(origin._text_ok("🐎".encode().hex().encode(), 1, 1), 1)


if __name__ == "__main__":
    unittest.main()
