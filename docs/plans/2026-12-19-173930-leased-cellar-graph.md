---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:39:30+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "49bfc04b94cb0eadb3197601f9c181e14f360df7"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-172407-staged-install-smoke.md"]
---

# leased-cellar-graph

## Purpose

Extend the installable FUSE prototype beyond its one graph at 49bfc04.

## Approach and alternatives

Generate both public fixture sets from checked Briev traces. Add a leased lab cellar mode with the existing graph layout and independent fixture ID checks. Preserve the existing CLI modes.

- Sharing one fixture identity loses the graph distinction even if public text agrees.

## Scope and documentation

Synthetic graphs, adapter, staged smoke tests and roadmap. Later increments cover session handoff and a VM launcher/broker.

## Verification

- Require 32 tests, seven local proofs, callbacks for both scope IDs, mounted static and both graphs through revocation and expiry, Praetor, all-source evidence and remote head.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:39:30+01:00 — Plan created before implementation.

- 2026-12-19T17:42:05+01:00 — Five mount scenarios and real cutoffs passed against staged binaries. Both directions of cross-graph fixture denial passed. All 32 tests, seven Briev proofs, callback sanitizers and Praetor passed.
