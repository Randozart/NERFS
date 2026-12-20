---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T14:10:02+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "190d9c0d14273da7ad6d633cd6f90f023d86a9d5"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-135021-graph-native-directory.md"]
---

# native-directory-tree

## Purpose

Support nested graph directories and file moves with stable open identity.

## Approach and alternatives

Use SQLite directory rows and native path keys. Preserve lazily allocated file identities through moves and enforce identity revisions on handle commits. Briev validates path components.

- A separate filesystem store would duplicate the existing node, receipt, branch and event logic.

## Scope and documentation

Baseline 190d9c0. One graph tree per store, mkdir/rmdir and regular-file rename between directories. Preserve existing flat mounts and branches.

## Verification

- Test nested listing and persistence, branch isolation, cross-directory rename, stale destination handles, and Vim in QEMU.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T14:10:02+01:00 — Plan created before implementation.

- 2026-12-20T14:14:44+01:00 — Added nested directories and stable file handle identities. Initial focused QEMU passed cross-directory move, write through moved handle, nested Vim save, branch isolation, events and remount. Final proof build verifies eight own Briev contracts including content version. Nested directory moves and nested snapshot/merge/restore remain separate.
