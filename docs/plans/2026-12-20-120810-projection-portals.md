---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:08:10+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "0b86ff9b36e8deea09b96fb268819a6f86e83636"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-114301-configurable-readonly-mount.md"]
---

# projection-portals

## Purpose

Add internal portals to the configurable standalone mount.

## Approach and alternatives

Declare canonical targets in Briev and render relative symlinks to declared entries at mount time.

- Arbitrary symlink strings would require resolving paths through chained symlinks before publication.

## Scope and documentation

Briev manifest schema, Linux readlink projection and mounted coverage for convergent routes and loops. Baseline 0b86ff9.

## Verification

- Run proof gate, callback tests, staged QEMU smoke and documentation links.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:08:10+01:00 — Plan created before implementation.

- 2026-12-20T12:09:29+01:00 — Briev validates portal declaration and canonical targets. The adapter renders internal relative links and callback checks cover root, file and loop destinations. VM logs are in /tmp/nerfs-portals-vm.log.
