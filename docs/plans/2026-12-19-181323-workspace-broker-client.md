---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T18:13:23+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "95267a95fa5c1f80bb897dd40fc40548c2bdc953"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-180650-local-workspace-broker.md"]
---

# workspace-broker-client

## Purpose

Exercise the public client entry point at 95267a9.

## Approach and alternatives

Add a bounded one-record client that keeps its authenticated socket open from proposal to commit and reports uncertain commit outcomes.

- Raw test JSON does not exercise an installable client workflow.

## Scope and documentation

Installed Linux CLI and separate-UID integration. Keep FUSE writes behind a documented future commit contract.

## Verification

- Run the installed client as a mapped UID, test operator approval and durable receipt, then run all repository gates and push.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T18:13:23+01:00 — Plan created before implementation.

- 2026-12-19T18:17:05+01:00 — The installed client submitted from the mapped workspace UID, waited for approval, committed generation two and matched the independent durable receipt. Full suite and seven Briev proofs passed.
