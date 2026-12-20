---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T13:50:21+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "2f6e5a0fb1c99f12e0879a07edf672a4eb3590cd"
supersedes: []
superseded_by: []
related: []
---

# graph-native-directory

## Purpose

Support editor-style atomic replacement inside a declared graph directory.

## Approach and alternatives

Project an existing node store under one directory. Reuse native RPC and transactional rename with an explicit Briev replacement admission rule. Capture directory listings per open.

- Allowing write-through on all graph directory edges would leave alias and rename semantics ambiguous.

## Scope and documentation

Baseline 2f6e5a0. One flat native directory per graph, create/unlink/rename, immutable other entries, pinned open handles.

## Verification

- Exercise server transactions, stale open handles, concurrent operations, and editor-style saves in a focused QEMU run.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T13:50:21+01:00 — Plan created before implementation.

- 2026-12-20T13:56:37+01:00 — Added one declared flat native directory, stable listing snapshots and atomic same-directory replacement. SQLite tests verify no-replace, exact replay, retained revisions and one durable event. The mounted syscall save passed after disabling libfuse hidden renames for pinned handles. Vim verification uses a corrected backupskip option.
