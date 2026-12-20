---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T12:17:35+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "017bbed191d27a634022c2b1724ff73f473c5170"
supersedes: []
superseded_by: []
related: []
---

# native-view-branches

## Purpose

Give native views isolated editable branches and explicit merge.

## Approach and alternatives

Fork an independent store from one snapshot. Compare base, branch, and current bytes with a Briev three-way rule. Apply checked mutations in one transaction.

- A live kernel overlay would add a second namespace and persistence model.

## Scope and documentation

Flat native node store with base snapshot, separate SQLite branch files, transactional conflict detection and merge. Baseline 017bbed.

## Verification

- Test branch isolation, merge of disjoint changes, edit/delete conflict and no partial commit.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T12:17:35+01:00 — Plan created before implementation.

- 2026-12-20T12:19:06+01:00 — Native branches use independent populated database files. Briev verifies the three-way decision and the target merge is one SQLite transaction. Tests cover disjoint merge, idempotent retry of an unchanged branch, and rollback of earlier edits and events on conflict. Physical copy-on-write and mounted writes remain open.
