---
schema: "codex-work-plan/v1"
created_at: "2026-12-22T10:51:08+01:00"
timezone: "Europe/Amsterdam"
status: "planned"
baseline_commit: "871a02b7ae71187d1b7d0f92fdd655301107f7e1"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-22-100918-readme-ecosystem-bindings.md"]
---

# readme-terminal-capture

## Purpose

Show the live NERFS projection demo in the README and publish it to GitHub.

## Approach and alternatives

Place the existing monochrome PNG at docs/images/nerfs-terminal-demo.png and embed it under Try the filesystem with a short caption and descriptive alt text.

- A repository-relative image keeps the screenshot versioned with the README. A separate transcript in the repository would duplicate the capture.

## Scope and documentation

README, captured PNG and dated plan. Baseline 871a02b has a runnable filesystem walkthrough.

## Verification

- Compare the PNG to the approved local capture and validate the relative image path and source-bound quick checks. Store final evidence under /tmp/nerfs-readme-capture-evidence. Verify the pushed commit on origin/master.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-22T10:51:08+01:00 — Plan created before implementation.

- 2026-12-22T10:51:17+01:00 — Embedded the byte-identical terminal PNG under Try the filesystem. Checked the caption against the captured mount output and confirmed the PNG contains only the synthetic guest transcript.
