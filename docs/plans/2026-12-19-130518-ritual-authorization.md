---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T13:05:18+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: null
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-125831-architecture.md"]
---

# ritual-authorization

## Purpose

Document public rituals as requests for independently approved authority, preserving the existing ten-test lab.

## Approach and alternatives

Separate the shell request, trusted confirmation and enforced workspace. Reject if a public response alone grants authority or a simulated repair looks confirmed to an operator.

- A secret puzzle creates a memorization burden and can be copied. Per-command approval would interrupt ordinary maintenance.

## Scope and documentation

Architecture decision, vocabulary, usability and acceptance scenarios, README and changes. No runtime changes.

## Verification

- Review for consistency with broker scope and withdrawal. Run make test, Praetor and source checks including offline links.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T13:05:18+01:00 — Plan created before implementation.

- 2026-12-19T13:07:03+01:00 — User identified the Bridge of Death. Added a proposed name, quest and changing consequence check alongside the public ritual vocabulary. Run make test, Praetor and evidence.py run/status on an identical copy in /tmp/nerfs-ritual.wCnNLQ because the repository has no HEAD.
