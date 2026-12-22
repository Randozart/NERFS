---
schema: "codex-work-plan/v1"
created_at: "2026-12-22T09:33:38+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "baec1cb78ca4c9882eb26d6a3c1439693ec98a5b"
supersedes: []
superseded_by: []
related: []
---

# quick-vm-test-script

## Purpose

Provide a short user-facing script that stages the current NERFS checkout and boots a disposable QEMU guest to validate the mounted filesystem.

## Approach and alternatives

Create vm/quick-test.sh with an optional kernel argument and NERFS_QUICK_MODE controls. Default to the existing full staged smoke, with a native-only focused mode available for a faster run. Build into a temporary staging directory, discover /usr/lib/modules/$(uname -r)/vmlinuz, run vm/smoke.sh, and report the final guest marker.

- Duplicating the initramfs and guest test logic would drift from vm/smoke.sh; maintaining a separate manual QEMU command in README would remain error-prone.

## Scope and documentation

Add a wrapper around the existing staged QEMU smoke, including build, kernel discovery, cleanup and clear pass/fail output. Reuse vm/smoke.sh and avoid duplicating guest logic.

## Verification

- Run shellcheck, bash -n, and a real quick VM invocation. Update vm/README.md with usage and record evidence in the plan.

## Results and evidence

Added `vm/quick-test.sh` as a reusable wrapper around `vm/smoke.sh`. The default
focused mode runs the native filesystem checks through Linux FUSE, while
`--full`, `--editor`, `--benchmark` and an explicit kernel path are available
through options and environment variables. Staging and initramfs work use
`/scratch/briev-builds` when available, with a `$TMPDIR` fallback.

The wrapper was run from `/tmp` with automatic kernel discovery and printed
`NERFS_VM_PASSED`. The guest exercised immutable graphs, configurable
projections, native graph writes, portals, close-commit behavior, remount and
token restoration. The temporary staging and guest work directories were
removed. `bash -n` and ShellCheck passed for `vm/quick-test.sh`.

## Change history

- 2026-12-22T09:33:38+01:00 — Plan created before implementation.
- 2026-12-22T09:43:00+01:00 — Implemented the wrapper and documented it. Changed
  the default to focused mode for speed; `--full` selects the complete guest.
  Redirected staging and VM work to `/scratch/briev-builds` to follow the
  repository build-placement rule.
- 2026-12-22T09:45:00+01:00 — End-to-end focused VM run passed with
  `NERFS_VM_PASSED`; ShellCheck and shell syntax checks passed.
