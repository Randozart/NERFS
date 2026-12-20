---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T14:42:46+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "874d32afa47f32e5e96813b444c06cb608633280"
supersedes: []
superseded_by: []
related: []
---

# investigate-broker-vm-timeouts

## Purpose

Diagnose and address issues 5 and 6 and reverify fixes 1–4.

## Approach and alternatives

Capture guest process state while waiting, distinguish connection from readiness, and keep negative authorization assertions.

- Increasing deadlines alone would obscure the stalled phase.

## Scope and documentation

Baseline 874d32a. Full staged QEMU harness and broker lifecycle measurements.

## Verification

- Run full guest, callback checks and fresh repository verification; record any reproduced issue.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T14:42:46+01:00 — Plan created before implementation.

- 2026-12-20T14:45:07+01:00 — Moved listener publication after schema and policy startup. Added live process diagnostics before terminating timed-out guest subprocesses, preserving the original failure and bounded cleanup. Added listener-order regression; check-mirror passed. Simplified the legacy tree baseline helper after Praetor reported its complexity. Full guest observations are recorded separately.
