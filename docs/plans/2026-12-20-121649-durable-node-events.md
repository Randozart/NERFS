---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:16:49+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "8e3d21129a2c3f374792661575b5d3398fa3ed9e"
supersedes: []
superseded_by: []
related: []
---

# durable-node-events

## Purpose

Expose durable commit reactions for native node mutations.

## Approach and alternatives

Use an opt-in per-store rule and an outbox row in the same SQLite transaction as the mutation and receipt.

- Post-commit append can lose an event between the mutation and observer delivery.

## Scope and documentation

Persist one event per newly committed native mutation with stable IDs and CLI cursor/ack. Baseline 8e3d211. No changes to mounted read observer.

## Verification

- Exercise retries, rollback, persistence and ack behavior. Run all repository tests.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:16:49+01:00 — Plan created before implementation.

- 2026-12-20T12:17:23+01:00 — Opt-in durable change events use the existing committed node transaction, with batch polling and idempotent acknowledgment. Verified stale-write rejection, recovery across reopening, deduplication and increasing sequence.
