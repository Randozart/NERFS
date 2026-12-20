---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T13:33:45+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "75a51894d2d9c33516f4cc88b68de0d7ab1da6ec"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-121735-native-view-branches.md"]
---

# native-copy-on-write

## Purpose

Avoid duplicating unchanged object bytes inside a native branch.

## Approach and alternatives

Use a SQLite view for visible rows and transactional tombstones for inherited names. Reuse Briev mutation and merge decisions.

- Cross-database blob references would make branches depend on the lifetime and availability of their source.

## Scope and documentation

Baseline 75a5189. New branches store a pinned base once and a sparse overlay. Existing branches retain their old layout.

## Verification

- Test storage sparsity, nested branches, edits, deletes, rename, recovery and legacy layout. Run repository gates.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T13:33:45+01:00 — Plan created before implementation.

- 2026-12-20T13:35:04+01:00 — Sparse branches preserve one local base snapshot, copy edited content into private rows and mask deletions with tombstones. Focused tests passed for SQL row counts, source isolation, rename, delete/recreate, nested fork and legacy merge. Cross-database byte sharing remains separate.
