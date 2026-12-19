---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:43:02+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "16fa3ffecab46520169fe440fa68c9be2c9880fa"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-173930-leased-cellar-graph.md"]
---

# interactive-mount-handoff

## Purpose

Connect an Absinthe journey to the installable FUSE graph from 16fa3ff.

## Approach and alternatives

Add optional standalone launcher that opens one private temporary mount after passage. Hand the chosen graph and original boot-clock start to the adapter. Supervise teardown on session exit.

- A fresh lease during handoff could extend exposure beyond the original passage window.

## Scope and documentation

Synthetic interactive launcher and installation. Include both routes and normal teardown. Retain the standalone mirror CLI.

## Verification

- End-to-end staged launcher test for both journeys, explicit leave and EOF, callback validation for boot-clock start, full suite, Praetor, and push.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:43:02+01:00 — Plan created before implementation.

- 2026-12-19T17:45:46+01:00 — Both installed journeys read through FUSE and detached on leave or EOF. Rejected malformed, future and expired passage times. The 32 tests and Praetor passed. The staged smoke target includes the launcher checks.
