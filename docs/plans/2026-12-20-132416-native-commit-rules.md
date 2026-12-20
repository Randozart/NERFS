---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T13:24:16+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "769bd149de4f7b21fbb71f415b9e62238f2e9ba4"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-121649-durable-node-events.md"]
---

# native-commit-rules

## Purpose

Configure which native commits enter the durable reaction feed.

## Approach and alternatives

Store validated operation/name selectors transactionally; use a Briev match predicate and emit a single durable event per mutation.

- One event per rule would change the established event identity and retry contract.

## Scope and documentation

Baseline 769bd14. Preserve existing feed and old databases. Filter normal writes, merge and restore.

## Verification

- Test legacy enable, filtering, rename endpoints, overlapping rules, reconfiguration, rollback and restart. Run Briev and repository gates.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T13:24:16+01:00 — Plan created before implementation.

- 2026-12-20T13:25:47+01:00 — Six own Briev contracts proved. Focused tests exercise legacy enable, exact source and target matching, overlapping rules, replay, reopen and disabling future events. All pending events keep their sequence and payload.
