---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T18:06:50+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "39ce2ddf384adf92593ebc5406d6dd01d2a82f30"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-175358-workspace-console.md"]
---

# local-workspace-broker

## Purpose

Exercise OS-bound admission for the synthetic record at 39ce2dd.

## Approach and alternatives

Use a rootless-testable broker with distinct Unix peer UIDs, separate operator and client sockets, one approved connection and a boot-clock lease. Serialize requests and reuse SQLite receipts.

- A shared UID or caller-supplied identity would leave the operator boundary unenforced.

## Scope and documentation

Linux lab broker and record integration. Keep FUSE immutable until the separate-UID integration passes.

## Verification

- Test actual Unix peer credentials with separate UIDs, approval, denial, revoke, expiry, disconnect and restart. Run make test, Praetor, all-source verification and push.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T18:06:50+01:00 — Plan created before implementation.

- 2026-12-19T18:12:52+01:00 — Staged service passed actual three-UID isolation, exact approval, one-shot commit, withdrawal, disconnect on either endpoint, real 60-second expiry and restart receipt lookup. Full suite and seven Briev proofs passed. Uses a configured dedicated client UID under the local operator account.
