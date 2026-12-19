---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T22:34:43+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "cd912c16fe06678148c83b9851b341380ef2e0a1"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-190525-briev-workspace-core.md", "docs/architecture/broker.md", "docs/architecture/writes.md", "docs/architecture/incident-access.md"]
---

# scoped-workspace-nodes

## Purpose

Advance NERFS from a single-record synthetic workspace to launcher-assigned scoped authorization, multi-node synthetic storage, and durable audit/fault coverage while keeping Briev as the policy owner.

## Approach and alternatives

Run three disjoint implementation tracks in parallel with subagents: (1) Briev scoped-grant policy plus Python C-ABI wrapper and tests; (2) Briev multi-node storage policy plus SQLite adapter and tests; (3) durable append-only audit sink plus malformed-input/fault tests. The primary agent owns the plan, shared build/install wiring, broker integration, docs and final verification so subagents edit only their assigned new files.

- Keep extending the single-record broker in Python. Rejected because it would leave the new scope and multi-node transitions outside Briev and keep the single-record limitation. A full multi-workspace daemon inside Briev was also rejected for now because Unix socket identity and SQLite remain host boundaries.

## Scope and documentation

New Briev policy modules and Python adapters/tests for scoped grants and multi-node synthetic nodes, a durable audit module, root integration into workspace_broker/workspace_console/Makefile/docs, and focused lab tests. No production credentials, real host isolation, or claims of production readiness.

## Verification

- Compile every Briev module with --verify-bodies; run focused C-ABI and SQLite tests, the full make test suite, staged install smoke, separate-UID broker expiry and QEMU smoke, Praetor/Ruff/managed evidence, then commit and push each verified increment.

## Results and evidence

- Three parallel subagents produced disjoint policy tracks: `scope_policy` added `briev/scope.bv`, `workspace_scope.py` and C-ABI tests; `nodes_storage` added `briev/nodes.bv`, `workspace_nodes.py` and SQLite/receipt tests; `audit_sink` added `briev/audit.bv`, `workspace_audit.py` and audit durability/UTF-8 tests. The primary agent reviewed and integrated all three, added prefix-mode scope support and the armed-commit liveness recheck, and fixed boundary issues found during review.
- Scope: [briev/scope.bv](../../briev/scope.bv) owns one launcher-issued workspace/operation grant (exact or prefix), use budget, strict deadline, revocation and armed-commit liveness. [workspace_broker.py](../../workspace_broker.py) gained `--workspace`, `--allow-operation`, `--scope-prefix`, `--scope-uses`, `--scope-ttl` and `--audit-log`; clients cannot assert or widen scope, and `inspect` shows workspace and scope facts. Uses are reserved at commit arming; conflicts consume the reserved use fail-closed.
- Storage: [briev/nodes.bv](../../briev/nodes.bv) and [workspace_nodes.py](../../workspace_nodes.py) provide create, replace, append, truncate, rename and delete with 1–64 code-point single-component names, 4096-byte nodes, per-node generations, durable canonical receipts, atomic rename and serialized writers. [workspace_nodes_console.py](../../workspace_nodes_console.py) installs as `nerfs-nodes`. This is a standalone library/console milestone; the single-record broker and FUSE mount do not yet route multi-node operations.
- Audit: [briev/audit.bv](../../briev/audit.bv) owns event/decision/reason classification and strict bounded UTF-8-hex validation; [workspace_audit.py](../../workspace_audit.py) provides owner-only 0600 JSONL append with `flock`, per-record `fsync`, secret-field rejection and explicit incomplete-tail recovery. Broker writes grant/propose/approve/revoke/commit/deny/expire/disconnect/recover records without payload contents; audit failure rolls back proposal/approval, keeps withdrawal effective and reports unknown outcome after commit.
- Verification: `make test` passed **74 tests** with proofs: session 7 own, workspace 5 own, scope 5 own, nodes 4 own, audit 3 own. The separate-UID broker smoke passed real 60-second expiry, scope enforcement, audit output and repeated-`SIGINT` cleanup; `make smoke-install` passed graphs, interactive sessions, workspace console and `nerfs-nodes`; the isolated QEMU smoke printed `NERFS_VM_PASSED` including scoped broker/audit/repeated-interrupt checks. Praetor and managed Ruff passed. Logs: `/tmp/nerfs-wave-final5-test.log`, `/tmp/nerfs-wave-final-smoke-install.log`, `/tmp/nerfs-wave-final-broker.log` and `/tmp/nerfs-wave-signal-vm.log`.
- Final source-bound evidence is stored outside the repository under `/tmp/nerfs-workspace-nodes-evidence`; the exact run path is recorded in the completion report.

## Change history

- 2026-12-19T22:34:43+01:00 — Plan created before implementation.

- 2026-12-19T23:18:25+01:00 — Integrated parallel subagent outputs with scope enforcement/audit in the broker, standalone multi-node CLI, build/install targets, tests and VM checks. 74 tests and all four policy proof gates passed; final separate-UID expiry and QEMU scoped-broker smoke passed after making repeated-SIGINT socket cleanup deterministic. Final evidence follows before commit and push.

- 2026-12-19T23:21:35+01:00 — First evidence run exposed two integration issues: without an explicit NERFS_SCOPE_LIB, the wrapper picked an older /scratch/briev-builds/nerfs-scope build, and managed Ruff flagged import/with-statement style nits in the new smoke/tests plus a non-executable shebang console. Changed wrapper defaults to the main build directory, fixed Ruff findings, chmod 755 nerfs-nodes, and reran 74 tests.

- 2026-12-19T23:23:03+01:00 — A second evidence Ruff pass found one remaining nested with in test_workspace_nodes that the earlier literal replacement had missed. Fixed it, reran managed Ruff and 74 tests.
