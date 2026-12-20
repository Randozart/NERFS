---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:12:58+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "48d2e1c4c6d9c0f749ca53c9af8da5f8cd4a9047"
supersedes: []
superseded_by: []
related: []
---

# native-object-snapshots

## Purpose

Connect persistent native objects to standalone NERFS projections.

## Approach and alternatives

Reuse the existing node table and a single SQLite read statement. Stream a bounded JSON snapshot whose binary entries decode in Briev.

- Reading list and contents in separate transactions can mix object generations.

## Scope and documentation

One coherent flat snapshot from the existing Briev-validated SQLite store, with exact binary content and CLI export. Live writable handles and overlays are separate increments.

## Verification

- Test exact binary bytes, conflict/replay, old snapshot stability, and mounting a generated manifest.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:12:58+01:00 — Plan created before implementation.

- 2026-12-20T12:15:24+01:00 — Exported an exact binary manifest from a single SQLite query. The staged CLI exported stored bytes, the callback check covered non-UTF-8 and NUL, and the standalone QEMU smoke mounted a hex entry. See /tmp/nerfs-native-vm.log.
