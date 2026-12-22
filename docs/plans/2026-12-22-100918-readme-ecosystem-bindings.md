---
schema: "codex-work-plan/v1"
created_at: "2026-12-22T10:09:18+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "350d3a0f23b39c7648269957e533508ef4cf42e9"
supersedes: []
superseded_by: []
related: []
---

# readme-ecosystem-bindings

## Purpose

Reframe the top-level README around NERFS as a standalone reactive filesystem, distinguish the future layered ecosystem from working code, and enumerate all current bindings and interfaces.

## Approach and alternatives

Lead with what NERFS is and what exists today, add a current-binding map covering FUSE mounts, CLIs, Briev policy libraries, Python host modules and event/IPC interfaces, then describe intended observer/controller/security layers and mark planned pieces clearly. Keep the lab walkthrough and signed-session examples as secondary implementation detail.

- A monolithic feature checklist would blur fixed filesystem behavior, lab security stack and future proposals; appending a binding table to the current short introduction would leave the ecosystem framing unclear.

## Scope and documentation

README.md only. Preserve the existing interactive Absinthe walkthrough and security-status details while clarifying the current bindings, operating contracts and future ecosystem.

## Verification

- Check documentation links with the source-bound verification runner, confirm commands and names against Makefile and CLI parsers, and review the rendered structure and wording.

## Results and evidence

Rewrote `README.md` around NERFS as a standalone filesystem and separated the
current implementation from the intended ecosystem. Added a complete binding
inventory covering mounted filesystems, installed CLIs and subcommands, event
and broker control interfaces, session capability delivery, the six compiled
Briev policy libraries and the installed Python host adapters. Kept the
Absinthe walkthrough, signed-session example and production limits as secondary
sections.

Cross-checked the README command list against the Makefile install target: all
14 installed `nerfs-*` commands and all six installed `libnerfs-*.so` policy
libraries are listed. Final source-bound documentation and repository checks are
stored under `/tmp/nerfs-readme-evidence`.

## Change history

- 2026-12-22T10:09:18+01:00 — Plan created before implementation.
- 2026-12-22T10:20:00+01:00 — Rewrote the README with current bindings, layered
  ecosystem guidance and explicit production limits. Cross-checked installed
  command and library names against the Makefile.
