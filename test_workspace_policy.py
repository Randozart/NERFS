# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the compiled Briev workspace policy and its C ABI."""

import unittest

import workspace_policy as policy


class LifecycleTests(unittest.TestCase):
    """Cover authorization transitions directly through the Briev library."""

    def setUp(self):
        """Start every test from an empty authority state."""
        policy.ws_reset()

    def propose(self, now=1000, owner=11, request=("one", 0, b"ab")):
        """Submit one valid proposal through Briev."""
        operation, expected, payload = request
        return policy.ws_propose(
            now, owner, policy.encode_operation(operation), expected,
            policy.encode_payload(payload),
        )

    def test_proposal_validation_and_fidelity(self):
        """Store exact Unicode operation IDs and binary payloads in Briev."""
        self.assertEqual(policy.ws_phase(), 0)
        self.assertLess(self.propose(owner=0), 0)
        self.assertLess(self.propose(now=-1), 0)
        self.assertLess(self.propose(request=("one", -1, b"")), 0)
        self.assertLess(self.propose(request=("one", 2**63 - 1, b"")), 0)
        self.assertLess(self.propose(request=("", 0, b"")), 0)
        self.assertLess(self.propose(request=("a" * 129, 0, b"")), 0)
        self.assertLess(self.propose(request=("one", 0, b"x" * 4097)), 0)
        self.assertEqual(policy.ws_phase(), 0)
        operation = "a\0🐎"
        payload = b"\x00\xffrecord"
        self.assertEqual(self.propose(request=(operation, 0, payload)), 1)
        self.assertEqual(policy.ws_phase(), 1)
        self.assertEqual(policy.ws_request(), 1)
        self.assertEqual(policy.ws_serial(), 1)
        self.assertEqual(policy.decode_operation(policy.ws_operation()), operation)
        self.assertEqual(policy.decode_payload(policy.ws_payload()), payload)
        self.assertEqual(policy.ws_deadline(), 1000 + 60_000_000_000)
        self.assertEqual(policy.ws_inspect_deadline(), 0)
        self.assertLess(self.propose(now=1001), 0)
        self.assertEqual(policy.ws_serial(), 1)

    def test_approval_binding_and_status(self):
        """Only the exact request and a live owner can become approved."""
        number = self.propose()
        self.assertEqual(policy.ws_status(11, number, 1100, 1, 1), 0)
        self.assertEqual(policy.ws_status(12, number, 1100, 1, 1), -1)
        self.assertEqual(policy.ws_status(11, number + 1, 1100, 1, 1), -1)
        before = policy.ws_deadline()
        self.assertLess(policy.ws_approve(22, number + 1, before - 1, 1), 0)
        self.assertEqual(policy.ws_phase(), 1)
        deadline = policy.ws_approve(22, number, before - 1, 1)
        self.assertEqual(deadline, before - 1 + 60_000_000_000)
        self.assertEqual(policy.ws_phase(), 2)
        self.assertEqual(policy.ws_approver(), 22)
        self.assertEqual(policy.ws_inspect_deadline(), deadline)
        self.assertEqual(policy.ws_status(11, number, deadline - 1, 1, 1), 1)
        self.assertLess(policy.ws_approve(23, number, deadline - 1, 1), 0)
        self.assertEqual(policy.ws_phase(), 2)

    def test_pending_expiry_boundaries(self):
        """Approval is accepted one nanosecond before expiry and denied at it."""
        number = self.propose()
        pending = policy.ws_deadline()
        self.assertEqual(policy.ws_observe(pending - 1, 1, 1), 0)
        self.assertEqual(policy.ws_phase(), 1)
        self.assertLess(policy.ws_approve(22, number, pending, 1), 0)
        self.assertEqual(policy.ws_phase(), 0)
        number = self.propose(now=5000)
        self.assertEqual(policy.ws_approve(22, number, pending + 999, 1), pending + 999 + 60_000_000_000)
        policy.ws_reset()
        self.assertEqual(self.propose(now=1000), 1)
        self.assertEqual(self.propose(now=1000 + 60_000_000_000), 2)
        self.assertEqual(policy.ws_request(), 2)

    def test_commit_lease_is_one_shot_and_rechecked(self):
        """Arm once, recheck at the boundary, and discard authority on failure."""
        number = self.propose(now=1000)
        lease = policy.ws_approve(22, number, 2000, 1)
        self.assertEqual(policy.ws_commit_begin(12, number, 2001, 1, 1), 0)
        self.assertEqual(policy.ws_commit_begin(11, number + 1, 2001, 1, 1), 0)
        self.assertEqual(policy.ws_phase(), 2)
        self.assertEqual(policy.ws_commit_begin(11, number, lease - 1, 1, 1), 1)
        self.assertEqual(policy.ws_phase(), 3)
        self.assertEqual(policy.ws_commit_begin(11, number, lease - 1, 1, 1), 0)
        self.assertEqual(policy.ws_commit_check(lease - 1, 1, 1), 1)
        self.assertEqual(policy.ws_commit_check(lease - 1, 0, 1), 0)
        self.assertEqual(policy.ws_phase(), 0)
        self.assertEqual(policy.ws_commit_check(lease - 1, 1, 1), 0)

        number = self.propose(now=3000)
        lease = policy.ws_approve(22, number, 4000, 1)
        self.assertEqual(policy.ws_commit_begin(11, number, lease, 1, 1), 0)
        self.assertEqual(policy.ws_phase(), 0)
        number = self.propose(now=5000)
        lease = policy.ws_approve(22, number, 6000, 1)
        self.assertEqual(policy.ws_commit_begin(11, number, 6001, 1, 1), 1)
        self.assertEqual(policy.ws_commit_check(lease, 1, 1), 0)
        self.assertEqual(policy.ws_commit_end(), 0)
        self.assertEqual(policy.ws_phase(), 0)

    def test_revoke_disconnect_and_reset(self):
        """Withdrawal is exact, connection-bound and never reuses old authority."""
        number = self.propose()
        self.assertEqual(policy.ws_revoke(number + 1, 1100), 0)
        self.assertEqual(policy.ws_phase(), 1)
        self.assertEqual(policy.ws_revoke(number, 1100), 1)
        self.assertEqual(policy.ws_phase(), 0)
        self.assertEqual(policy.ws_revoke(number, 1100), 0)
        self.assertEqual(self.propose(now=2000), 2)

        number = policy.ws_request()
        self.assertEqual(policy.ws_approve(22, number, 2100, 1) > 0, True)
        self.assertEqual(policy.ws_disconnect(99), 0)
        self.assertEqual(policy.ws_disconnect(11), 1)
        self.assertEqual(policy.ws_phase(), 0)

        number = self.propose(now=3000)
        policy.ws_approve(22, number, 3100, 1)
        self.assertEqual(policy.ws_disconnect(22), 1)
        self.assertEqual(policy.ws_phase(), 0)

        number = self.propose(now=4000)
        policy.ws_approve(22, number, 4100, 1)
        policy.ws_reset()
        self.assertEqual(policy.ws_phase(), 0)
        self.assertEqual(policy.ws_serial(), 0)
        self.assertEqual(policy.ws_commit_begin(11, number, 4200, 1, 1), 0)

    def test_observe_connection_liveness(self):
        """Pending needs a live owner; approved state also needs the approver."""
        number = self.propose()
        self.assertEqual(policy.ws_observe(1100, 1, 0), 0)
        self.assertEqual(policy.ws_phase(), 1)
        self.assertEqual(policy.ws_observe(1100, 0, 1), 1)
        self.assertEqual(policy.ws_phase(), 0)

        number = self.propose(now=2000)
        policy.ws_approve(22, number, 2100, 1)
        self.assertEqual(policy.ws_observe(2200, 1, 0), 1)
        self.assertEqual(policy.ws_phase(), 0)

        number = self.propose(now=3000)
        policy.ws_approve(22, number, 3100, 1)
        self.assertEqual(policy.ws_commit_begin(11, number, 3200, 0, 1), 0)
        self.assertEqual(policy.ws_phase(), 0)


class RecordPolicyTests(unittest.TestCase):
    """Exercise pure record validation and transition decisions in Briev."""

    def test_validation_limits(self):
        """Accept exact limits, binary data and Unicode; reject boundaries."""
        self.assertEqual(policy.record_max_bytes(), 4096)
        self.assertEqual(policy.record_validate(
            policy.encode_operation("🐎" * 128), 0, policy.encode_payload(b"x" * 4096)
        ), 1)
        for operation, expected, payload in (
            ("", 0, b""),
            ("a" * 129, 0, b""),
            ("ok", -1, b""),
            ("ok", 2**63 - 1, b""),
            ("ok", 0, b"x" * 4097),
        ):
            with self.subTest(operation=operation[:4], expected=expected,
                              payload=len(payload)):
                self.assertEqual(policy.record_validate(
                    policy.encode_operation(operation), expected,
                    policy.encode_payload(payload)
                ), 0)

    def test_decisions_and_generations(self):
        """Apply, replay, conflict, reuse and invalid requests stay distinct."""
        payload = policy.encode_payload(b"new")
        other = policy.encode_payload(b"other")
        self.assertEqual(policy.record_next(0), 1)
        self.assertEqual(policy.record_next(7), 8)
        self.assertEqual(policy.record_next(-1), -1)
        self.assertEqual(policy.record_decide(0, payload, 0, -1, b""), 0)
        self.assertEqual(policy.record_decide(0, payload, 1, -1, b""), -1)
        self.assertEqual(policy.record_decide(0, payload, 1, 1, payload), 1)
        self.assertEqual(policy.record_decide(0, other, 1, 1, payload), -2)
        self.assertEqual(policy.record_decide(0, payload, 1, 2, payload), -2)
        self.assertEqual(policy.record_decide(-1, payload, 0, -1, b""), -3)
        self.assertEqual(policy.record_decide(
            0, policy.encode_payload(b"x" * 4097), 0, -1, b""
        ), -3)


if __name__ == "__main__":
    unittest.main()
