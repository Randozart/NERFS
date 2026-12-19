---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:24:07+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "abbe5f183f441adfcad2e49fc975654830d2cebf"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-165640-metadata-cutoff.md"]
---

# staged-install-smoke

## Purpose

Make staged install and the three mounted tests repeatable from abbe5f1.

## Approach and alternatives

Add a Make target that isolates its temporary DESTDIR, reuses install and the existing Python smoke harness, propagates failures and cleans its staging directory.

- Manual staging is flexible but requires several commands and explicit cleanup.

## Scope and documentation

Makefile, operator documentation and changelog. Keep host installation separate.

## Verification

- Run with an isolated TMPDIR and nondefault PREFIX, assert cleanup on success and a forced install failure, and verify 32 tests, seven Briev proofs, Praetor, all-source evidence and the GitHub push.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:24:07+01:00 — Plan created before implementation.

- 2026-12-19T17:30:28+01:00 — Preflight passed all three mounted checks with a prefix containing a space. Isolated TMPDIR was empty afterward and a supplied DESTDIR was untouched. A forced compiler failure returned nonzero and cleared staging. The preflight used the existing debug binary. Final gates use a rebuilt Briev compiler.

- 2026-12-19T17:32:50+01:00 — Fresh release build passed 32 tests and seven local proofs. The staged target passed static, withdrawal and expiry with the custom prefix, removed staging and mounts, and left the supplied DESTDIR untouched. Forced compiler failure returned nonzero and removed staging.
