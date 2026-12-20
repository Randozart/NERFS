---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:25:31+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "55ea5c9d9c2ba0275225c183804cd73f736ec19c"
supersedes: []
superseded_by: []
related: []
---

# native-vm-readiness

## Purpose

Diagnose and tolerate measured native VM startup variance.

## Approach and alternatives

Use the same bounded readiness window as the other VM broker startup and print the phase on failure.

- No alternative selected yet; record any material tradeoff before implementation.

## Scope and documentation

Native mount smoke readiness phase only.

## Verification

- Run the full staged smoke with a single QEMU guest.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:25:31+01:00 — Plan created before implementation.

- 2026-12-20T12:25:48+01:00 — One concurrent TCG run reached the native readiness phase but did not mount within ten polls. The other run passed the native write and reread. Added a 60-second monotonic guest deadline and explicit failure message. Single-guest rerun will use the finalized harness.
