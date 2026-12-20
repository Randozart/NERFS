---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:21:24+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "124be423048f7546c02975f82130e4af2c2a46a6"
supersedes: []
superseded_by: []
related: []
---

# native-writable-mount

## Purpose

Mount persistent native nodes read-write independently of Absinthe.

## Approach and alternatives

Share the node adapter and RPC codecs with a separately identified native endpoint and keep transactions in the existing store.

- No alternative selected yet; record any material tradeoff before implementation.

## Scope and documentation

Reuse flat node FUSE callbacks and existing SQLite storage. Standalone owner-only server.

## Verification

- Test native RPC and mounted writes, conflicts and recovery with a disposable staged database.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:21:24+01:00 — Plan created before implementation.

- 2026-12-20T12:24:07+01:00 — Installed native server uses one private owner-only Unix socket, shared FUSE callbacks, strict RPC and Briev-backed SQLite transactions. Focused tests passed. The VM completed its native mounted write/fsync/unmount/reopen phase. Split Views from Storage and simplified command handling to pass Praetor.
