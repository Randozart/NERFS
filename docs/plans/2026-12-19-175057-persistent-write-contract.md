---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:50:57+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "615be5f5d777ee4488cd44fcaad0d0b4ec226e57"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-174821-isolated-vm-smoke.md"]
---

# persistent-write-contract

## Purpose

Define the first persistent storage milestone for a disposable synthetic workspace at 615be5f.

## Approach and alternatives

Specify one whole-file replacement, a commit point, directory durability and explicit outcome recovery. Keep leased reads and public graphs independent.

- General POSIX mutation would require precise contracts for partial writes, rename, mmap and crash recovery.

## Scope and documentation

Architecture decision and evaluation cases for a fixed synthetic record.

## Verification

- Review decision table against revocation, retries and crash points, then run project tests, Praetor, link checks and all-source evidence.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:50:57+01:00 — Plan created before implementation.

- 2026-12-19T17:52:44+01:00 — Implemented the SQLite record and receipt store. Rollback at final admission, process exit before commit, stale generation and lost-reply retry were verified. Host suite and Praetor passed. The storage API is separate from the mounted public graphs.
