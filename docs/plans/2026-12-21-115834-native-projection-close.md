---
schema: "codex-work-plan/v1"
created_at: "2026-12-21T11:58:34+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "66742c5949da9097450d0a66433416b61a33a4df"
supersedes: []
superseded_by: []
related: []
---

# native-projection-close

## Purpose

Make ordinary copy and editor close operations publish native graph writes without explicit fsync while preserving stale-writer checks and single-commit behavior.

## Approach and alternatives

Route FUSE flush through the existing native_commit path. Clear dirty state after a successful commit so repeated descriptor flushes are no-ops, retain failed state after an error, and keep fsync as an explicit barrier using the same commit helper. Extend the mounted regression with GNU cp, duplicate descriptor close, conflict, and readback coverage.

- Commit in release(2), which cannot reliably report write failure to close callers; or require every client to call fsync, which breaks ordinary cp and editors.

## Scope and documentation

Native graph FUSE projection close/flush callbacks, mounted regression coverage in fuse/smoke_graph_write.py, and the graph projection contract in fuse/README.md; leave flat and brokered node mount contracts unchanged.

## Verification

- Run focused native and projection tests, a real FUSE mount check with plain cp and explicit sync, make test, and the source-bound verification evidence runner. Commit and push only after source gates pass.

## Results and evidence

Implemented native graph close commits in `fuse/projection.c` by sharing the `native_commit` path between `flush` and `fsync`. Successful close or sync publishes the staged snapshot; repeated descriptor closes without new bytes do not write again, and failed or stale commits remain sticky until reopening. Flat and brokered mounts retain their existing approval and sync contracts.

The mounted regression now covers plain `cp`, duplicate descriptor close followed by `fsync`, close-only stale-writer rejection, and readback. A host FUSE mount passed those checks; the focused QEMU run passed with Vim and remount; `make check-projection` and the 226-test `make test` suite passed. Final source-bound evidence is stored outside the repository.

## Change history

- 2026-12-21T11:58:34+01:00 — Plan created before implementation.
- 2026-12-21T12:05:00+01:00 — Implemented close commits, added regression coverage and updated the projection contract. Host FUSE, QEMU, C callback and repository unit checks passed; awaiting final source-bound verification.
