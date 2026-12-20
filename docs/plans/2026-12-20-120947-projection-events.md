---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:09:47+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "9d5ecdea9dc75690ef70bc07c38247199188c7a5"
supersedes: []
superseded_by: []
related: []
---

# projection-events

## Purpose

Emit read-only projection events to a local observer.

## Approach and alternatives

Use a nonblocking inherited pipe with atomic records. Expose sequence gaps and final drop count.

- A blocking plugin call would couple consumer latency to filesystem requests.

## Scope and documentation

Briev rule mask, FUSE callback outcomes and bounded local pipe delivery. Baseline portal mount.

## Verification

- Test rule validation, pipe saturation, concurrent mount VM smoke and repository checks.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:09:47+01:00 — Plan created before implementation.

- 2026-12-20T12:12:04+01:00 — Briev matches all five callback classes. A nonblocking pipe provides ordered best-effort events and cumulative loss. Callback tests exercise all masks, full pipes and reader loss. The QEMU projection smoke verified read and listing delivery.
