---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T17:53:58+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "18a22849962e38d31978d668fc87c2b3f3bbbf7f"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-175057-persistent-write-contract.md"]
---

# workspace-console

## Purpose

Exercise persistent records through an installable local workspace console at 18a2284.

## Approach and alternatives

Use a controlling terminal to show the selected database and approve a fixed operation for a short boot-clock lease. Read bounded content from a caller-selected file and query receipts separately.

- An Absinthe parser command would give the simulated session authority over the record.

## Scope and documentation

Synthetic local operator tool and integration tests. Device-bound identity, WSL origin and independent recovery stay in the production roadmap.

## Verification

- Test interactive denial, replacement and receipt recovery with a PTY. Stage executable, run full suite, repository gates and verify publication.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T17:53:58+01:00 — Plan created before implementation.

- 2026-12-19T17:57:08+01:00 — Staged interactive test passed decline, approval and receipt lookup. The console uses the local operator account and a sixty-second boot-clock lease. Device identity and privileged workspace isolation remain separate milestones.
