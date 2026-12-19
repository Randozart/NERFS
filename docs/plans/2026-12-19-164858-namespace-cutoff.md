---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T16:48:58+01:00"
timezone: "Europe/Amsterdam"
status: "planned"
baseline_commit: "8397339e15cb72c898358dc7a7de6371f148febb"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-163606-mapping-cutoff.md"]
---

# namespace-cutoff

## Purpose

Verify directory and symlink closure on the synthetic Linux mirror at 8397339 with 32 tests and seven numeric proofs.

## Approach and alternatives

Hold directory and link descriptors across both cutoffs. Check fresh opens, listing and relative traversal. Recheck authorization before returning names or link text and inject interruption during callbacks.

- Path-only tests can miss operations on held descriptors. Separate previously buffered entries from new requests.

## Scope and documentation

Linux FUSE adapter, smoke tests, evaluation and installed guide. Preserve root metadata for cleanup.

## Verification

- Static and two live staged mounts, interrupted callbacks, sanitizers, make test, Praetor and all-source validation. Any new names or link text after closure falsify the cutoff claim.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T16:48:58+01:00 — Plan created before implementation.
