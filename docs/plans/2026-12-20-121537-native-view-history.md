---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:15:37+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "3752f5f16cfa9a2079ac4ca793490391f4164964"
supersedes: []
superseded_by: []
related: []
---

# native-view-history

## Purpose

Retain immutable mountable snapshots for native view history.

## Approach and alternatives

Store snapshot rows in the native SQLite database, using the existing node generation policy for mutations and one write transaction to freeze a snapshot.

- External snapshot files introduce a second publication boundary.

## Scope and documentation

Named snapshots stored atomically with bounded manifest bytes, CLI save/export/list, fork by copying within the native store. Baseline 3752f5f. Keep live mounts immutable.

## Verification

- Test retained binary data, missing and duplicate snapshots, deterministic history and staged manifest mounting.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:15:37+01:00 — Plan created before implementation.

- 2026-12-20T12:16:37+01:00 — Implemented retained named snapshots and a combined /history projection. The capture is one SQLite read snapshot, followed by atomic name publication in a separate transaction. Fork/merge remains a separate increment. Tests cover retained versions across replacement and restart.
