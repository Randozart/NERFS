---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T19:05:25+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "1270dd30a5b10275c1eaacf3918dbd0ae903d320"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-184845-mounted-broker-loss.md", "docs/architecture/broker.md", "docs/architecture/writes.md", "docs/plans/2026-12-19-132311-briev-session.md"]
---

# briev-workspace-core

## Purpose

Move synthetic workspace authorization and record-transition policy out of Python and into compiled, verified Briev, while keeping sockets, SQLite, clocks, and OS confinement as thin host adapters.

## Approach and alternatives

Add a C-callable Briev workspace policy library with exported integer/string operations for proposal, approval, revocation, disconnect, expiry, one-shot commit admission, and record generation transitions. Compile it to a static/shared library through the Makefile; replace Python-owned broker state and record decision branches with ctypes calls into this Briev library. Preserve the existing externally observable socket, SQLite, clock, and QEMU-tested behavior and add differential/negative tests for the Briev policy.

- Keep the broker state machine in Python and add only more documentation. Rejected because it leaves the security-sensitive authorization lifecycle outside the Briev contracts the user asked to maximize. A full Briev Unix-socket server is also rejected for now because the current compiler/runtime does not yet provide the required socket/credential and SQLite integration without unsafe glue.

## Scope and documentation

briev/workspace.bv, build and install targets, workspace_broker.py, workspace_record.py, focused Python and FUSE/QEMU tests, affected architecture/broker/writes docs, CHANGES.md and dated plan results. No host production guarantees or real protected data.

## Verification

- Run make briev plus focused policy tests, make test, make check-mirror, staged install smoke, Praetor validate --warn, relevant FUSE/QEMU broker and mounted-workspace checks, and the verified-development evidence run/status; commit and push each verified increment.

## Results and evidence

- Added [briev/workspace.bv](../../briev/workspace.bv), a C-callable shared policy library with 26 exported functions. Briev owns the broker's empty/pending/approved/committing lifecycle, request numbering, proposal retention, connection binding, pending and approval deadlines, one-shot commit admission and record validation/replay/conflict decisions.
- Kept only host adaptation in Python: [workspace_policy.py](../../workspace_policy.py) binds the explicit Briev state pointer and pure exports; [workspace_broker.py](../../workspace_broker.py) supplies `SO_PEERCRED` connection tokens, socket liveness, `CLOCK_BOOTTIME` and JSON; [workspace_record.py](../../workspace_record.py) performs SQLite transactions from Briev decisions; [workspace_console.py](../../workspace_console.py) uses Briev's lease boundary.
- The Briev build proves five local numeric contracts (`live_gate`, `generation_after`, `lease_after`, `hex_char`, `hex_nibble`) while CStr validation and stateful transitions are runtime-tested. The full session build retains seven proofs.
- Added [test_workspace_policy.py](../../test_workspace_policy.py) for direct C-ABI lifecycle, expiry, disconnect, one-shot, Unicode/binary fidelity and record-decision tests. Broker smoke now also checks two back-to-back `SIGINT`s; the broker ignores a duplicate interrupt during shutdown.
- DeepSeek Flash supplied an independent design brief for the phase model and boundary test matrix. An attempted external code-review upload was rejected because it contained uncommitted source, so no external code review is claimed and the local implementation review remained in the primary agent.
- Recorded two upstream Briev compiler defects: [#324](https://github.com/Randozart/briev-lang/issues/324) for the String-in-`txn` crash and [#325](https://github.com/Randozart/briev-lang/issues/325) for `fmt` stripping comments/SPDX headers and failing to re-parse `session.bv`.
- Verification: `make test` passed 44 tests with seven session proofs and five workspace proofs; `make smoke-install` passed static/live graphs, interactive handoff and workspace console; the separate-UID broker smoke passed real 60-second expiry, revocation, disconnect, restart and repeated-`SIGINT` shutdown; the isolated QEMU smoke printed `NERFS_VM_PASSED` including the writable mount and broker-loss path; Praetor and Ruff passed. Logs were kept in `/tmp/nerfs-final3-make-test.log`, `/tmp/nerfs-final-smoke-install.log`, `/tmp/nerfs-final2-vm.log` and `/tmp/nerfs-final2-install.log`.
- Final source-bound evidence for the committed or frozen tree is recorded outside the repository under `/tmp/nerfs-workspace-final-evidence` by the verified-development runner; the exact run directory is in the completion response.

## Change history

- 2026-12-19T19:05:25+01:00 — Plan created before implementation.

- 2026-12-19T20:00:00+01:00 — Implemented Briev-owned broker lifecycle and record policy with thin Python/SQLite/socket adapters. Direct policy tests, 44-test suite, staged install smoke, real 60-second broker expiry and isolated QEMU writable mount passed. Filed Briev #324 and #325. Final release-mode validation and source-bound evidence follow before commit/push.

- 2026-12-19T20:01:27+01:00 — The verified-development managed Ruff run flagged two host type checks (ValueError to TypeError) and one import ordering issue after the first commit. Fixed them while preserving the wire-level invalid response mapping; reran make test before the final evidence run.

- 2026-12-19T20:02:39+01:00 — The second managed Ruff pass identified the two operation-ID type checks specifically (lines 119/56), not the expected-generation checks. Changed both invalid-type raises to TypeError; JSON dispatch still maps TypeError to invalid. Reran make test and the exact evidence Ruff command before commit.
