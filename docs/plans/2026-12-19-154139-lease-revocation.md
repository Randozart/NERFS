---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T15:41:39+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "288225fd5308df38daddc64bb59e6747d81a7a34"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-151523-identity-gate.md"]
---

# lease-revocation

## Purpose

Extend the verified trace at 288225f with 60-second passage leases and explicit revocation.

## Approach and alternatives

Use deterministic one-second clock events and a bounded countdown. Only passage into cellar or mirror starts time. Fail on any renewal by activity or retained state after revoke. Delegate design and edge tests to DeepSeek Flash.

- A real clock would make boundary tests slow and nondeterministic.

## Scope and documentation

Briev session, compiler proof guard, Python reference comparisons and documentation. No OS access.

## Verification

- Preserve 18 tests, compare before/at/after deadline and fresh grants with Python. Verify numeric contracts, Praetor, evidence run/status, and report confirmed compiler bugs upstream.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T15:41:39+01:00 — Plan created before implementation.

- 2026-12-19T15:46:22+01:00 — Three numeric proofs and 21 tests passed. Clock ticks consume no challenge input and revocation clears the lease. A guarded-call warning did not reproduce in isolated builds. No new confirmed compiler defect. Final make test, Praetor and evidence.py run/status in /tmp/nerfs-lease.YoTDv4.
