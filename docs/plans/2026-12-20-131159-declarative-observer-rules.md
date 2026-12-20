---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T13:11:59+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "14d1b577fd44b9ec9d28ed1baa5c437c8983b293"
supersedes: []
superseded_by: []
related: []
---

# declarative-observer-rules

## Purpose

Configure filesystem interactions that emit distinct reaction events.

## Approach and alternatives

Parse an optional JSON rules file in Briev, bind exact paths at startup, and match operation and outcome with a verified Briev predicate.

- A blocking plugin or shell callback would couple observer behavior to filesystem request completion.

## Scope and documentation

Standalone read-only FUSE mount and its inherited event pipe. Baseline 14d1b57.

## Verification

- Check all rule outcomes and validation, unchanged mask mode, pipe saturation, and mounted delivery in the standalone QEMU guest.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T13:11:59+01:00 — Plan created before implementation.

- 2026-12-20T13:18:53+01:00 — Briev parses rule arrays and proves operation, inode and result matching. Callback tests passed including legacy mask delivery, malformed rules, zero-byte reads and failed lookup. Standalone QEMU verified the rule IDs for a mounted read and directory listing. Logs /tmp/nerfs-declarative-check.log and /tmp/nerfs-declarative-vm.log.
