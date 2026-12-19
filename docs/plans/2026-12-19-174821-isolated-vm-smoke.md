---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:48:21+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "3fe03ef83193193e3fde510a95b5fb34eb111d6f"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-174302-interactive-mount-handoff.md"]
---

# isolated-vm-smoke

## Purpose

Verify the staged NERFS filesystem in a disposable guest at 3fe03ef.

## Approach and alternatives

Build a small initramfs from explicitly selected local executables and the installed mirror. Boot with a supplied Linux kernel, serial output and no network or disk shares. Check both graphs and withdrawal.

- A host mount exercise does not check the guest deployment path.

## Scope and documentation

Linux x86-64 VM smoke harness, operator docs and plan.

## Verification

- Boot guest under QEMU TCG, require exact success marker and clean shutdown. Run full suite and Praetor before pushing.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:48:21+01:00 — Plan created before implementation.

- 2026-12-19T17:50:26+01:00 — Booted Linux 6.18.64 in QEMU TCG. Both leased FUSE graphs served the expected fixtures, returned permission denied after withdrawal and unmounted cleanly. Guest reported NERFS_VM_PASSED and exited through the no-reboot setting. All 32 host tests and Praetor passed.
