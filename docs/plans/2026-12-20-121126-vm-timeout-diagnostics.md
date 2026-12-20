---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:11:26+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "9d5ecdea9dc75690ef70bc07c38247199188c7a5"
supersedes: []
superseded_by: []
related: []
---

# vm-timeout-diagnostics

## Purpose

Address NERFS issues 5 and 6 in the VM harness.

## Approach and alternatives

Keep explicit denial and missing endpoint checks. Distinguish readiness from later failures and use phase output plus a separate overall watchdog.

- Treating broker timeout as successful replay rejection would invalidate the smoke.

## Scope and documentation

Broker readiness/exit smoke diagnostics and bounded TCG runtime. Existing timeout failure recorded at 0b86ff9.

## Verification

- Run Python tests and full staged VM smoke. Preserve and report any repeated timeout.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:11:26+01:00 — Plan created before implementation.

- 2026-12-20T12:11:48+01:00 — Distinguish broker readiness errors, require a reason for replay rejection, and report artifact/listener state on timeout. VM run will use fresh smoke scripts.

- 2026-12-20T12:14:22+01:00 — Full staged QEMU smoke passed, including both replay identities, broker readiness and final regression checks. Guest serial log: /tmp/nerfs-timeouts-vm.log.
