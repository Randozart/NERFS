---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:20:20+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "d2a35ed4bab1ef7354797e637a42853c649827fa"
supersedes: []
superseded_by: []
related: []
---

# native-view-restore

## Purpose

Restore a retained native view transactionally.

## Approach and alternatives

Reuse the Briev merge decision and native mutation functions. Under one writer transaction, retain the previous head and apply all changes.

- No alternative selected yet; record any material tradeoff before implementation.

## Scope and documentation

CLI restore of codec-generated native snapshots, with pre-restore snapshot retained.

## Verification

- Test restore and automatic previous-generation retention, rollback on duplicate retention name and durable events.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:20:20+01:00 — Plan created before implementation.

- 2026-12-20T12:21:06+01:00 — Restore reuses native transaction and change-event handling. The focused test covers duplicate retention-name rejection, recoverable old bytes, object deletion, increasing generation and event count.
