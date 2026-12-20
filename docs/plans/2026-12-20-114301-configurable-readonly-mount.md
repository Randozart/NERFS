---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T11:43:01+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "43c9041bd8010235aa7b747c895823de465d2168"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-20-113744-view-roadmap.md"]
---

# configurable-readonly-mount

## Purpose

Deliver the first standalone configurable NERFS mount.

## Approach and alternatives

Use a bounded JSON manifest describing the projected tree, json-c and libfuse3 already in the build. Validate canonical parent order and stable numeric identity in Briev.

- A low-level FUSE rewrite adds lifecycle work before mounted tests establish a need.

## Scope and documentation

Synthetic regular files and directories, immutable projection, Briev identity constraints, staged install and tests. Baseline 43c9041. Portals and reactions follow.

## Verification

- Test malformed manifests, stable directory metadata and reads, concurrent mounts, existing tests, staged install.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T11:43:01+01:00 — Plan created before implementation.

- 2026-12-20T11:50:57+01:00 — Briev standard JSON now decodes manifests and Briev validates canonical paths. The verified projection rules own parent admission, listing position and read bounds. C binds the libfuse ABI and stores the immutable projection. Two concurrent OpenCode Go deepseek-v4.1-flash briefs advised on graph invariants and test coverage. Final callback, suite and VM logs are under /tmp/nerfs-projection-*.log. GUI acceptance and portal/reaction semantics remain future increments.
