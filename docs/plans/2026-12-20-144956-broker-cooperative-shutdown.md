---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T14:49:56+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "2f12093fb020ce421e368be68f72ad987f2a4c7a"
supersedes: []
superseded_by: []
related: []
---

# broker-cooperative-shutdown

## Purpose

Fix the reproduced broker shutdown stall at epoll_wait.

## Approach and alternatives

Use a signal wakeup descriptor on the service selector and bounded idempotent shutdown. Keep startup interruption handling until the selector owns signals.

- A longer timeout would leave missed shutdown wakeups undiagnosed.

## Scope and documentation

Baseline 2f12093. Preserve existing shutdown and authorization behavior.

## Verification

- Exercise real subprocess repeated interrupts and full QEMU regression.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T14:49:56+01:00 — Plan created before implementation.

- 2026-12-20T14:51:09+01:00 — Implemented a selector signal wakeup and a deterministic repeated-SIGINT unit test. The full run at 2f12093 passed startup and replay, then reproduced a stalled shutdown in epoll_wait. Filed NERFS #7. The updated guest run and gate evidence remain external.
