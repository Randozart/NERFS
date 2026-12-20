---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T13:41:30+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "d810c7726ce2c52a33475bf961b2a79d51830d56"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-122124-native-writable-mount.md"]
---

# writable-graph-entries

## Purpose

Project writable named native files into graph views.

## Approach and alternatives

Reuse the native sidecar and node-handle plumbing. Bind graph entries to one store and use a durable revision to reject delete/recreate races.

- A passthrough host path would bypass NERFS generation and commit rules.

## Scope and documentation

Baseline d810c77. Existing-file writes, fsync, aliases, branch isolation, stale-write rejection and durable commit events. Keep namespace immutable.

## Verification

- Target inherited aliases and concurrent writers, including delete/recreate, then run callback, staged Linux VM and repository gates.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T13:41:30+01:00 — Plan created before implementation.

- 2026-12-20T13:46:12+01:00 — Manifest native entries use a private store sidecar. Callback and transaction checks cover manifest admission, ABA rejection and idempotent event delivery. QEMU verifies a writable native object, synthetic content, portal alias, stale writer, source isolation and durable events. Final evidence is external.
