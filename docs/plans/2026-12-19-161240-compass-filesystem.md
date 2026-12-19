---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T16:12:40+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "91af87f0b9bb58c196580e8b773c578378e1f5a1"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-155758-fixture-reads.md"]
---

# compass-filesystem

## Purpose

Extend 91af87f and its 29 tests to all four pieces and compass settings with a staged Linux filesystem prototype.

## Approach and alternatives

Keep routing in Briev, validate inputs before the trace, preserve numeric proofs and expose only a fixed synthetic view through a small adapter. Reject incorrect walks reaching cellar, mutable mounts or installation requiring the checkout at runtime.

- A trace-only installer would not test filesystem semantics. Host-backed storage or live authentication would exceed this milestone.

## Scope and documentation

Briev traversal and CLI, differential tests, read-only synthetic FUSE adapter and installation docs. No live authority, system installation or persistent mount.

## Verification

- Exercise 32 configurations across both gates, negative routes, existing tests, compile and exercise FUSE callbacks, staged DESTDIR smoke, mount only if supported, Praetor, evidence run/status and artifact freshness.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T16:12:40+01:00 — Plan created before implementation.

- 2026-12-19T16:22:34+01:00 — Seven numeric proofs and 32 Python tests passed, including 256 profile comparisons. C callback tests passed with ASan and UBSan. The host exposed /dev/fuse outside the sandbox. Verified temporary read-only mount and unmount. Final staged install, make test, Praetor and evidence.py run/status in /tmp/nerfs-chess.uHtNqm.
