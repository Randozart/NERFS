---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T18:27:46+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "8597a57cc88ed48fea7294d8f11b639b0eb5aa40"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-181323-workspace-broker-client.md"]
---

# mounted-record-commit

## Purpose

Deliver first durable FUSE record replacement from broker baseline 8597a57.

## Approach and alternatives

Add a separate fixed-record mount. Each open captures generation and bytes, and writes stage privately. Explicit fsync submits the exact replacement and waits for operator approval on one connection. Broker commit is the durability boundary.

- Commit on release cannot reliably report errors to ordinary callers. Generic writeback obscures the approval boundary.

## Scope and documentation

Synthetic fixed record, broker protocol, mount, staged integration and isolated guest. Immutable graphs retain existing behavior.

## Verification

- Test installed mount through distinct UIDs, approval, durable remount, denial, expiry, lost operator and conflict. Verify full suite, seven Briev proofs, Praetor, guest and GitHub.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T18:27:46+01:00 — Plan created before implementation.

- 2026-12-19T18:46:28+01:00 — DeepSeek Flash independently reviewed atomic truncation, fsync, bad close and remount tests. QEMU TCG passed two immutable graphs and separate-UID mounted record denial, actual proposal expiry, dirty close, approved dd fsync, stale generation and durable remount. Broker-only separate-UID checks passed disconnect and restart. Host suite 36 tests, seven Briev proofs and Praetor passed.
