---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T14:33:36+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "4d523dec63cab66464c3e4c1e9a5f66d13b0f1bf"
supersedes: []
superseded_by: []
related: []
---

# tree-moves-and-history

## Purpose

Complete directory moves and nested tree snapshot, merge and restore.

## Approach and alternatives

Move subtrees under one writer transaction preserving file identities. Store directory sets in fork bases and compare complete tree states through Briev merge decisions.

- Replaying a move as independent public mutations would expose intermediates and change event behavior.

## Scope and documentation

Baseline 4d523de. Preserve flat snapshots and branch formats.

## Verification

- Test cycle prevention, stale handles, nested and empty snapshot round trips, structural merge conflicts and a mounted directory move.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T14:33:36+01:00 — Plan created before implementation.

- 2026-12-20T14:36:45+01:00 — Directory moves preserve stable file handles in one transaction. Explicit directory baselines support nested three-way merge. Snapshot encoding retains empty directories and atomically restores the previous tree under a retained name. Unit tests cover cycles, moved handles, empty directories, merge conflicts and flat compatibility.
