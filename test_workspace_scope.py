# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the compiled Briev launcher-scope policy through its C ABI."""

import unittest

import workspace_scope as scope

NOW = 1_000_000_000
TTL = 60_000_000_000
MAX_TTL = 86_400_000_000_000
MAX_NOW_FOR_TTL = 9_223_285_636_854_775_807


class ScopePolicyTests(unittest.TestCase):
    """Check issue, exact operation binding, use accounting and withdrawal."""

    def setUp(self):
        """Start every test with no installed scope."""
        scope.reset()

    def test_issue_roundtrip_and_exact_operation(self):
        """Bind one exact operation and preserve Unicode/hex identifiers."""
        workspace = "workspace-🐎"
        operation = "record.replace\0v1"
        deadline = scope.issue(workspace, operation, NOW, TTL, 2)
        self.assertEqual(deadline, NOW + TTL)
        self.assertEqual(scope.active(), 1)
        self.assertEqual(scope.remaining(), 2)
        self.assertEqual(scope.deadline(), deadline)
        self.assertEqual(scope.workspace(), workspace)
        self.assertEqual(scope.operation(), operation)
        self.assertEqual(scope.check(operation, NOW), 1)
        self.assertEqual(scope.check(operation, NOW), 1)
        self.assertEqual(scope.remaining(), 2)
        for wrong in ("record.replace", "RECORD.REPLACE\0V1", operation + " ", ""):
            with self.subTest(wrong=wrong):
                self.assertEqual(scope.check(wrong, NOW), 0)
                self.assertEqual(scope.consume(wrong, NOW), 0)
                self.assertEqual(scope.remaining(), 2)
        self.assertLess(scope.issue("other", operation, NOW, TTL, 1), 0)
        self.assertEqual(scope.workspace(), workspace)
        self.assertEqual(scope.operation(), operation)

    def test_use_exhaustion(self):
        """Consume exactly the granted number of uses and never go negative."""
        deadline = scope.issue("ws", "commit", NOW, TTL, 3)
        self.assertEqual(deadline, NOW + TTL)
        self.assertEqual(scope.consume("commit", deadline - 1), 1)
        self.assertEqual(scope.consume("commit", deadline - 1), 1)
        self.assertEqual(scope.consume("commit", deadline - 1), 1)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.consume("commit", deadline - 1), 0)
        self.assertEqual(scope.check("commit", deadline - 1), 0)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.active(), 1)
        self.assertEqual(scope.revoke(), 1)
        self.assertEqual(scope.active(), 0)

    def test_expiry_boundaries(self):
        """Observe and checks use strict deadline comparison and clear at equality."""
        deadline = scope.issue("ws", "read", NOW, TTL, 2)
        self.assertEqual(scope.observe(deadline - 1), 0)
        self.assertEqual(scope.active(), 1)
        self.assertEqual(scope.check("read", deadline - 1), 1)
        self.assertEqual(scope.consume("read", deadline - 1), 1)
        self.assertEqual(scope.observe(deadline), 1)
        self.assertEqual(scope.active(), 0)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.deadline(), 0)
        self.assertEqual(scope.workspace(), "")
        self.assertEqual(scope.operation(), "")
        self.assertEqual(scope.observe(deadline), 0)
        new_deadline = scope.issue("ws2", "write", deadline, TTL, 1)
        self.assertEqual(new_deadline, deadline + TTL)
        self.assertEqual(scope.active(), 1)

    def test_expiry_through_check_and_reissue(self):
        """An expired hold is cleared by a check and can be replaced at its boundary."""
        first = scope.issue("ws", "read", NOW, 100, 1)
        self.assertEqual(scope.check("read", first), 0)
        self.assertEqual(scope.active(), 0)
        second = scope.issue("ws", "write", first, 100, 1)
        self.assertEqual(second, first + 100)
        self.assertEqual(scope.check("write", first), 1)
        self.assertEqual(scope.check("write", first - 1), 0)

    def test_issue_validation_and_overflow_bounds(self):
        """Reject invalid identifiers, clocks, TTLs and use counts."""
        self.assertLess(scope.issue("", "read", NOW, TTL, 1), 0)
        self.assertLess(scope.issue("ws", "", NOW, TTL, 1), 0)
        self.assertLess(scope.issue("a" * 129, "read", NOW, TTL, 1), 0)
        self.assertLess(scope.issue("ws", "a" * 129, NOW, TTL, 1), 0)
        self.assertLess(scope.issue("ws", "read", -1, TTL, 1), 0)
        self.assertLess(scope.issue("ws", "read", NOW, 0, 1), 0)
        self.assertLess(scope.issue("ws", "read", NOW, -1, 1), 0)
        self.assertLess(scope.issue("ws", "read", NOW, MAX_TTL + 1, 1), 0)
        self.assertLess(scope.issue("ws", "read", MAX_NOW_FOR_TTL + 1, 1, 1), 0)
        self.assertLess(scope.issue("ws", "read", NOW, TTL, 0), 0)
        self.assertLess(scope.issue("ws", "read", NOW, TTL, 1025), 0)
        self.assertLess(scope.issue_hex(b"AA", b"72", NOW, TTL, 1), 0)
        self.assertLess(scope.issue_hex(b"0", b"72", NOW, TTL, 1), 0)
        self.assertLess(scope.issue_hex(b"zz", b"72", NOW, TTL, 1), 0)
        self.assertEqual(scope.active(), 0)
        deadline = scope.issue("ws", "read", MAX_NOW_FOR_TTL, MAX_TTL, 1024)
        self.assertEqual(deadline, 9_223_372_036_854_775_807)
        self.assertEqual(scope.remaining(), 1024)


    def test_prefix_mode_and_exact_separation(self):
        """Prefix scopes cover distinct operations without matching mid-string."""
        deadline = scope.issue("ws", "rec:", NOW, TTL, scope.ScopeOptions(2, 1))
        self.assertEqual(deadline, NOW + TTL)
        self.assertEqual(scope.prefix_mode(), 1)
        self.assertEqual(scope.check("rec:one", NOW), 1)
        self.assertEqual(scope.check("rec:two", NOW), 1)
        self.assertEqual(scope.remaining(), 2)
        self.assertEqual(scope.consume("rec:one", NOW), 1)
        self.assertEqual(scope.remaining(), 1)
        self.assertEqual(scope.consume("rec:two", NOW), 1)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.check("rec:three", NOW), 0)
        self.assertEqual(scope.consume("rec:three", NOW), 0)
        self.assertEqual(scope.revoke(), 1)
        scope.issue("ws", "rec:", NOW, TTL, scope.ScopeOptions(2, 0))
        self.assertEqual(scope.prefix_mode(), 0)
        self.assertEqual(scope.check("rec:", NOW), 1)
        self.assertEqual(scope.check("rec:one", NOW), 0)
        self.assertEqual(scope.consume("rec:one", NOW), 0)
        self.assertEqual(scope.remaining(), 2)
        self.assertLess(scope.issue("ws", "rec:", NOW, TTL, scope.ScopeOptions(1, 2)), 0)

    def test_check_live_ignores_remaining_uses_but_honors_deadline(self):
        """A reserved use still passes the armed-commit liveness recheck."""
        deadline = scope.issue("ws", "rec:", NOW, TTL, scope.ScopeOptions(1, 1))
        self.assertEqual(scope.consume("rec:one", NOW), 1)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.check("rec:one", NOW), 0)
        self.assertEqual(scope.check_live("rec:one", NOW), 1)
        self.assertEqual(scope.check_live("wrong", NOW), 0)
        self.assertEqual(scope.check_live("rec:one", deadline), 0)
        self.assertEqual(scope.active(), 0)

    def test_prefix_must_start_at_the_first_hex_digit(self):
        """Mid-string containment and shorter inputs never satisfy a prefix."""
        scope.issue("ws", "rec:", NOW, TTL, scope.ScopeOptions(1, 1))
        for wrong in ("xrec:one", "rec", "re", "REC:one"):
            with self.subTest(wrong=wrong):
                self.assertEqual(scope.check(wrong, NOW), 0)
                self.assertEqual(scope.consume(wrong, NOW), 0)
                self.assertEqual(scope.remaining(), 1)
        self.assertEqual(scope.consume("rec:one", NOW), 1)
        self.assertEqual(scope.remaining(), 0)

    def test_negative_time_denies_without_mutation(self):
        """A bad host clock cannot consume or revoke an installed scope."""
        scope.issue("ws", "read", NOW, TTL, 2)
        self.assertEqual(scope.check("read", -1), 0)
        self.assertEqual(scope.consume("read", -1), 0)
        self.assertEqual(scope.observe(-1), 0)
        self.assertEqual(scope.active(), 1)
        self.assertEqual(scope.remaining(), 2)

    def test_revoke_and_reset(self):
        """Explicit withdrawal and reset clear authority and allow reissue."""
        scope.issue("ws", "read", NOW, TTL, 2)
        self.assertEqual(scope.revoke(), 1)
        self.assertEqual(scope.revoke(), 0)
        self.assertEqual(scope.active(), 0)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.workspace(), "")
        self.assertEqual(scope.operation(), "")
        scope.issue("ws", "read", NOW, TTL, 2)
        scope.reset()
        self.assertEqual(scope.active(), 0)
        self.assertEqual(scope.remaining(), 0)
        self.assertEqual(scope.deadline(), 0)


if __name__ == "__main__":
    unittest.main()
