---
schema: "codex-work-plan/v1"
created_at: "2026-12-21T12:20:06+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "a4456bbb8252bc2f2f1aff3a8b2d6f6a2c75327e"
supersedes: []
superseded_by: []
related: []
---

# open-issues-closeout

## Purpose

Verify the fixes for issues 1-7 end to end, close all open issues with source-bound evidence, and repair any gap exposed by mounted or full-guest testing.

## Approach and alternatives

Audit each fix against current code and tests, run targeted host checks and a full staged QEMU smoke (plus smoke-install for expiry/withdrawal cases), measure broker startup/readiness in the guest, then add only bounded diagnostics or regression coverage where evidence is missing. Commit and push any fixes, comment with evidence on each issue, and close only issues whose acceptance criteria pass.

- Reimplementing already-merged fixes would discard verified Briev contracts and risk regressions; leaving issues open after passing full-guest evidence would obscure the current status.

## Scope and documentation

Live mirror lease enforcement, node mount permissions and RPC rename packets, QEMU broker startup/replay/shutdown reliability, issue 8 closure, and the already-pushed native projection close fix. Limit code changes to defects or test gaps found by current verification.

## Verification

- Run make test, make check-mirror, make projection-mount, make check-projection, make smoke-install, a full staged QEMU smoke, host mount probes as needed, and the source-bound verification runner. Recheck evidence freshness and GitHub issue states after pushing.

## Results and evidence

The issue fixes already present in the baseline were verified rather than
rewritten. One remaining defect was found during the full QEMU smoke:
`workspace_broker.main` only ignored SIGINT in its exception path, so a delayed
duplicate SIGINT during interpreter finalization could kill a cleanly stopped
broker. The main routine now ignores SIGINT after a normal exit as well, with
deterministic regression coverage in `test_broker_startup.py`.

Verification on the working tree:
- `make test`: 227 tests passed (`/tmp/nerfs-issues-make-test.log`).
- `make check-mirror`: callback lease tests passed (`/tmp/nerfs-issues-check-mirror.log`).
- `make smoke-install`: static, revoke, expire, cellar-revoke and cellar-expire
  mounts plus interactive and console checks passed (`/tmp/nerfs-issues-smoke-install.log`).
- Full staged QEMU with Vim: `NERFS_VM_PASSED`, including node mount, both replay
  rejections, scoped broker and repeated interrupt
  (`/tmp/nerfs-issues-full-vm-fix.log`).
- Local delayed double-SIGINT stress: 40/40 clean exits after the fix (10/40
  failed before it).
- `make check-projection` and the 226-test baseline suite passed earlier in the
  same checkout.

Final source-bound evidence is stored under `/tmp/nerfs-issues-final-evidence`.

## Change history

- 2026-12-21T12:20:06+01:00 — Plan created before implementation.
- 2026-12-21T12:35:00+01:00 — Full QEMU exposed a duplicate-SIGINT shutdown race;
  fixed in `workspace_broker.main` and added a regression test.
- 2026-12-21T12:44:00+01:00 — Rebuilt staging and reran the full QEMU guest,
  which printed `NERFS_VM_PASSED`. The staged FUSE expiry/revocation matrix and
  full 227-test suite also passed.
