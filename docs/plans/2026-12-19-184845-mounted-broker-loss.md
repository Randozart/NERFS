---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T18:48:45+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "0dd2a6b79ab7af7facafc2572e1f09e459dbea5f"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-182746-mounted-record-commit.md"]
---

# mounted-broker-loss

## Purpose

Verify an in-flight mounted fsync reports broker loss at 0dd2a6b.

## Approach and alternatives

Stop the broker after it observes a pending proposal, then restart it and query the receipt and committed bytes.

- Closing a test socket before the mount proposes would skip the in-flight failure path.

## Scope and documentation

QEMU smoke harness and verification notes.

## Verification

- Require EIO, no receipt and unchanged committed record after broker restart. Run tests, Praetor and push.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T18:48:45+01:00 — Plan created before implementation.

- 2026-12-19T18:51:51+01:00 — QEMU passed the writable mount suite with additional broker loss after inspection and before approval. The writer received EIO. Restart preserved the prior record and no receipt existed for the interrupted operation. DeepSeek Flash reviewed operator acceptance and receipt handling. All 36 tests and Praetor passed.
