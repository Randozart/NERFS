# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the Briev audit policy and durable append-only audit sink."""

import json
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import workspace_audit as audit


def sample(**overrides):
    """Build one complete valid synthetic audit record."""
    record = {
        "timestamp_ns": 1_000,
        "event": "grant",
        "decision": "allowed",
        "request_id": "req-1",
        "workspace_id": "ws-1",
        "operation": "op-1",
        "reason": "none",
    }
    record.update(overrides)
    return record


def hex_text(value):
    """Encode Python text for direct Briev helper checks."""
    return value.encode("utf-8").hex().encode("ascii")


class AuditPolicyTests(unittest.TestCase):
    """Verify the pure Briev vocabulary and UTF-8 validators."""

    def test_event_decision_and_reason_vocabulary(self):
        """Only the documented names produce nonzero Briev codes."""
        events = {
            "grant": 1, "propose": 2, "approve": 3, "revoke": 4, "commit": 5,
            "deny": 6, "disconnect": 7, "expire": 8, "recover": 9,
        }
        decisions = {
            "allowed": 1, "denied": 2, "recorded": 3, "recovered": 4, "failed": 5,
        }
        reasons = {
            "none": 1, "unapproved": 2, "expired": 3, "disconnected": 4,
            "revoked": 5, "conflict": 6, "invalid": 7, "lost": 8,
        }
        for name, code in events.items():
            self.assertEqual(audit.event_code(name), code)
        for name, code in decisions.items():
            self.assertEqual(audit.decision_code(name), code)
        for name, code in reasons.items():
            self.assertEqual(audit.reason_code(name), code)
        for value in ("", "GRANT", "unknown", "grant\n", "grant\x00"):
            with self.assertRaises(ValueError):
                audit.event_code(value)
        for value in ("", "ALLOWED", "unknown"):
            with self.assertRaises(ValueError):
                audit.decision_code(value)
        for value in ("", "NONE", "unknown"):
            with self.assertRaises(ValueError):
                audit.reason_code(value)

    def test_briev_utf8_validation(self):
        """Accept valid UTF-8 and reject overlong, surrogate and oversized input."""
        self.assertEqual(audit.text_ok(b"", 0, 0), 1)
        self.assertEqual(audit.text_ok(b"61", 1, 1), 1)
        self.assertEqual(audit.text_ok(hex_text("é"), 1, 1), 1)
        self.assertEqual(audit.text_ok(hex_text("€"), 1, 1), 1)
        self.assertEqual(audit.text_ok(hex_text("🐎"), 1, 1), 1)
        self.assertEqual(audit.text_ok(hex_text("é" * 128), 1, 128), 1)
        rejected = (
            (b"", 1, 1),
            (b"ff", 1, 1),
            (b"AA", 1, 1),
            (b"a", 1, 1),
            (b"c0af", 1, 2),
            (b"e08080", 1, 1),
            (b"eda080", 1, 1),
            (b"f4908080", 1, 1),
            (hex_text("é" * 129), 1, 128),
            (hex_text("a"), 2, 2),
            (hex_text("ab"), 1, 1),
        )
        for encoded, minimum, maximum in rejected:
            with self.subTest(encoded=encoded[:20], minimum=minimum, maximum=maximum):
                self.assertEqual(audit.text_ok(encoded, minimum, maximum), 0)

    def test_briev_hash_validation(self):
        """Require exactly 64 lowercase ASCII hex digits through Briev."""
        self.assertTrue(audit.hash_ok("a" * 64))
        self.assertTrue(audit.hash_ok("0123456789abcdef" * 4))
        for value in ("A" * 64, "g" * 64, "a" * 63, "a" * 65, "é" * 64):
            with self.subTest(value=value[:8]):
                self.assertFalse(audit.hash_ok(value))


class AuditLogTests(unittest.TestCase):
    """Verify durable append, validation failure and crash-tail handling."""

    def setUp(self):
        """Create a disposable owner-controlled audit directory."""
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "audit.jsonl"
        self.log = audit.AuditLog(self.path)

    def test_append_read_reopen_and_canonical_json(self):
        """Persist validated records in order as canonical owner-only JSONL."""
        first = self.log.append(sample())
        second = self.log.append(sample(
            timestamp_ns=2_000,
            event="deny",
            decision="denied",
            request_id="req-2",
            operation="op-2",
            reason="expired",
        ))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        lines = self.path.read_bytes().splitlines()
        self.assertEqual(len(lines), 2)
        for raw in lines:
            parsed = json.loads(raw.decode("ascii"))
            canonical = json.dumps(
                parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
            self.assertEqual(raw, canonical)
        self.assertEqual(audit.AuditLog(self.path).read_records(), [first, second])
        self.assertEqual(self.log.read_complete_records(), ([first, second], 0))

    def test_forbidden_and_unknown_fields_are_refused(self):
        """Never accept payload, key, password or unknown audit fields."""
        for forbidden in ("contents", "payload", "keystroke", "password", "secret", "key"):
            with self.subTest(field=forbidden):
                record = sample(**{forbidden: "sensitive"})
                with self.assertRaisesRegex(ValueError, "sensitive audit field"):
                    self.log.append(record)
        with self.assertRaisesRegex(ValueError, "unknown audit field"):
            self.log.append(sample(note="extra"))
        self.assertFalse(self.path.exists())

    def test_required_fields_bounds_and_types(self):
        """Reject missing fields, bad timestamps, bad names and oversized text."""
        with self.assertRaisesRegex(ValueError, "missing required audit fields"):
            self.log.append({"timestamp_ns": 1, "event": "grant"})
        for value in (-1, True, "1", 1.5, 2**63):
            with self.subTest(timestamp=value), self.assertRaises(ValueError):
                self.log.append(sample(timestamp_ns=value))
        for field in ("request_id", "workspace_id", "operation"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    self.log.append(sample(**{field: "x" * 129}))
                with self.assertRaises(TypeError):
                    self.log.append(sample(**{field: 7}))
        with self.assertRaises(ValueError):
            self.log.append(sample(event="unknown"))
        with self.assertRaises(ValueError):
            self.log.append(sample(decision="unknown"))
        with self.assertRaises(ValueError):
            self.log.append(sample(reason="unknown"))
        self.assertFalse(self.path.exists())

    def test_incomplete_tail_requires_explicit_truncation(self):
        """Exclude and report a crash fragment without silently dropping it."""
        first = self.log.append(sample())
        fragment = b'{"timestamp_ns":2'
        with self.path.open("ab") as stream:
            stream.write(fragment)
        records, trailing = self.log.read_complete_records()
        self.assertEqual(records, [first])
        self.assertEqual(trailing, len(fragment))
        with self.assertRaises(audit.AuditCorrupt):
            self.log.read_records()
        with self.assertRaisesRegex(audit.AuditCorrupt, "incomplete trailing"):
            self.log.append(sample(timestamp_ns=2))
        self.assertEqual(self.log.truncate_incomplete_tail(), len(fragment))
        second = self.log.append(sample(timestamp_ns=2))
        self.assertEqual(self.log.read_records(), [first, second])

    def test_malformed_and_noncanonical_complete_lines_rejected(self):
        """Fail on corruption in a complete line rather than skipping it."""
        self.log.append(sample())
        with self.path.open("ab") as stream:
            stream.write(b"not-json\n")
        with self.assertRaisesRegex(audit.AuditCorrupt, "malformed audit JSON"):
            self.log.read_complete_records()

        other = Path(self.enterContext(tempfile.TemporaryDirectory())) / "other.jsonl"
        other.write_bytes(audit.encode_record(
            {"timestamp_ns": 1, "event": "grant", "decision": "allowed"}
        ))
        with self.assertRaisesRegex(audit.AuditCorrupt, "missing hash chain"):
            audit.AuditLog(other).read_records()

    def test_permission_fail_closed(self):
        """Refuse to append after the audit file becomes group/world accessible."""
        self.log.append(sample())
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.log.append(sample(timestamp_ns=2))
        self.assertEqual(len(self.log.read_records()), 1)

    def test_concurrent_writers_preserve_complete_lines(self):
        """Serialize independent writers so every line remains complete JSON."""
        count = 48

        def write(index):
            workspace = audit.AuditLog(self.path)
            return workspace.append(sample(
                timestamp_ns=index,
                event="propose",
                decision="recorded",
                request_id=f"concurrent-{index}",
                workspace_id="ws-shared",
                operation=f"op-{index}",
            ))

        with ThreadPoolExecutor(max_workers=8) as pool:
            written = list(pool.map(write, range(count)))
        records = self.log.read_records()
        self.assertEqual(len(records), count)
        self.assertEqual({item["request_id"] for item in records},
                         {f"concurrent-{index}" for index in range(count)})
        self.assertEqual(len(written), count)
        self.assertTrue(self.path.read_bytes().endswith(b"\n"))


    def test_chain_hashes_links_and_external_head(self):
        """Chain each record to the prior hash and verify an external head."""
        first = self.log.append(sample())
        second = self.log.append(sample(timestamp_ns=2_000, request_id="req-2"))
        third = self.log.append(sample(timestamp_ns=3_000, request_id="req-3"))
        self.assertEqual(first["previous_hash"], audit.GENESIS_HASH)
        self.assertEqual(second["previous_hash"], first["record_hash"])
        self.assertEqual(third["previous_hash"], second["record_hash"])
        self.assertEqual(self.log.chain_head(), third["record_hash"])
        records = self.log.read_records()
        self.assertEqual(
            audit.verify_chain(records, expected_head=third["record_hash"]),
            third["record_hash"],
        )
        with self.assertRaisesRegex(audit.AuditCorrupt, "head mismatch"):
            audit.verify_chain(records, expected_head="f" * 64)
        self.assertIsNone(audit.verify_chain([]))
        empty = Path(self.enterContext(tempfile.TemporaryDirectory())) / "empty.jsonl"
        self.assertIsNone(audit.AuditLog(empty).chain_head())

    def test_chain_tamper_reorder_delete_and_missing_hashes(self):
        """Detect field edits, reordering, deletion and removed chain fields."""
        for index in range(3):
            self.log.append(sample(timestamp_ns=index, request_id=f"req-{index}"))
        records = self.log.read_records()
        tampered = [dict(record) for record in records]
        tampered[1]["timestamp_ns"] += 1
        with self.assertRaisesRegex(audit.AuditCorrupt, "hash mismatch"):
            audit.verify_chain(tampered)
        reordered = [records[0], records[2], records[1]]
        with self.assertRaisesRegex(audit.AuditCorrupt, "broken audit chain|hash mismatch"):
            audit.verify_chain(reordered)
        deleted = [records[0], records[2]]
        with self.assertRaisesRegex(audit.AuditCorrupt, "broken audit chain"):
            audit.verify_chain(deleted)
        missing = [dict(record) for record in records]
        missing[1].pop("record_hash")
        with self.assertRaisesRegex(audit.AuditCorrupt, "missing hash chain"):
            audit.verify_chain(missing)
        with self.assertRaisesRegex(audit.AuditCorrupt, "broken audit chain"):
            audit.verify_chain([dict(records[0], previous_hash="f" * 64)])

    def test_chain_truncation_is_detected_by_external_head(self):
        """An externally retained head detects whole-tail truncation."""
        for index in range(3):
            self.log.append(sample(timestamp_ns=index, request_id=f"req-{index}"))
        original = self.log.read_records()
        self.assertEqual(self.log.truncate_incomplete_tail(), 0)
        prefix = original[:2]
        self.assertEqual(audit.verify_chain(prefix), prefix[-1]["record_hash"])
        with self.assertRaisesRegex(audit.AuditCorrupt, "head mismatch"):
            audit.verify_chain(prefix, expected_head=original[-1]["record_hash"])

    def test_caller_cannot_supply_chain_fields(self):
        """Reserve chain fields for the audit sink and create no file on failure."""
        with self.assertRaisesRegex(ValueError, "managed by the audit log"):
            self.log.append(sample(previous_hash="0" * 64))
        with self.assertRaisesRegex(ValueError, "managed by the audit log"):
            self.log.append(sample(record_hash="0" * 64))
        self.assertFalse(self.path.exists())

    def test_file_tamper_breaks_verified_reads(self):
        """Rewriting a complete line with its old hash is rejected on read."""
        for index in range(2):
            self.log.append(sample(timestamp_ns=index, request_id=f"req-{index}"))
        records = self.log.read_records()
        records[0]["operation"] = "changed"
        raw = b"".join(audit.encode_record(record) for record in records)
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        with self.assertRaisesRegex(audit.AuditCorrupt, "hash mismatch"):
            audit.AuditLog(self.path).read_records()
        self.path.unlink()
        self.assertIsNone(audit.AuditLog(self.path).chain_head())

    def test_append_rejects_two_record_genesis_tamper(self):
        """Even a two-line tail rejects a mismatched genesis link on append."""
        first = self.log.append(sample())
        second = self.log.append(sample(timestamp_ns=2_000, request_id="req-2"))
        forged = dict(first, previous_hash="f" * 64)
        forged["record_hash"] = audit._record_hash(forged)
        forged_second = dict(second, previous_hash=forged["record_hash"])
        forged_second["record_hash"] = audit._record_hash(forged_second)
        self.assertEqual(second["previous_hash"], first["record_hash"])
        body = audit._canonical_bytes(forged) + b"\n"
        body += audit._canonical_bytes(forged_second) + b"\n"
        self.path.write_bytes(body)
        self.path.chmod(0o600)
        with self.assertRaisesRegex(audit.AuditCorrupt, "broken audit chain at genesis"):
            self.log.append(sample(timestamp_ns=3_000))


if __name__ == "__main__":
    unittest.main()
