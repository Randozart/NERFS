---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T11:30:26+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "4b51e137d74b90747f8cba58fc3691aeb7a13e33"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-154945-room-graph.md"]
---

# filesystem-core-spec

## Purpose

Specify the standalone navigation, presentation and reaction contracts for NERFS.

## Approach and alternatives

Define mount-scoped graph views, visible inode and handle semantics, and asynchronous reactions to observed operations. Record the kernel limits and a Linux acceptance slice.

- A shell-owned namespace excludes ordinary browsers. Caller-specific lookup and in-place root swaps would require cache and handle guarantees that the current adapter has not demonstrated.

## Scope and documentation

Architecture documentation and discovery links. Baseline 4b51e13: read-only fixed graph with optional launcher lease; separate brokered workspace.

## Verification

- Review the draft against the existing adapter and libfuse headers. Check offline Markdown links and git diff --check. Implementation acceptance belongs to the proposed mounted tests.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T11:30:26+01:00 — Plan created before implementation.

- 2026-12-20T11:31:41+01:00 — Drafted docs/architecture/filesystem.md and linked it from both overview pages. Reviewed current FUSE callbacks and libfuse 3.18.3 headers. Initial offline check passed all 58 link occurrences and git diff --check passed. This is specification review only; mounted acceptance remains future work.
