---
schema: "codex-work-plan/v1"
created_at: "2026-12-19T23:38:15+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "d7489bd4fb993fe7864c510da2aa915b42e0b6ac"
supersedes: []
superseded_by: []
related: ["docs/architecture/broker.md,docs/architecture/writes.md,docs/architecture/security.md,docs/architecture/incident-access.md,docs/plans/2026-12-19-223443-scoped-workspace-nodes.md"]
---

# multi-node-signed-isolation

## Purpose

Close the next three NERFS boundaries: route multi-node storage through the broker and a multi-file FUSE mount, authenticate launcher session/origin grants with Ed25519 signatures, and provide an explicit launcher/isolation layer with kernel-enforced safeguards and honest production limits.

## Approach and alternatives

Run three parallel subagents with disjoint file ownership: (1) node RPC protocol and multi-file FUSE adapter over the existing Briev-owned node store; (2) Briev origin-grant validation plus OpenSSL Ed25519 signing/verification and tests; (3) hardened session launcher primitives using per-session directories, environment scrubbing, UID/GID drop, no_new_privs, resource limits and optional bwrap/Landlock/seccomp, with explicit capability reporting. The primary agent owns the plan, Makefile/install wiring, workspace_broker integration, documentation, all shared-file edits and final validation. Preserve the existing single-record broker and mount while adding node commands and a separate multi-node mount. No production-readiness claims are made for software keys, optional sandbox flags or lab fixtures.

- Extending only the standalone nerfs-nodes console was rejected because it leaves broker approval and mounted filesystem semantics disconnected. A custom crypto implementation or a new Python crypto dependency was rejected because OpenSSL is present and authoritative. Claiming full production isolation from a software key or optional bwrap flags alone was rejected because kernel/tool availability varies and must be measured and reported.

## Scope and documentation

New multi-node broker protocol/FUSE adapter and tests; new Briev origin policy, Ed25519 grant helper and launcher integration points; hardened session launcher/isolation helpers and tests; Makefile/install targets; architecture docs, CHANGES/ISSUES entries; full regression, staged install, separate-UID broker, QEMU, Praetor/Ruff and source-bound evidence.

## Verification

- Compile every Briev module with --verify-bodies; run focused node RPC/mount, origin signature/expiry/tamper and isolation tests; make test; make smoke-install; separate-UID broker smoke including scoped/audit behavior; QEMU smoke; praetor validate --warn; managed Ruff and source-bound evidence; commit and push each verified increment to origin/master as Randy Smits-Schreuder Goedheijt <randozart@gmail.com>.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-19T23:38:15+01:00 — Plan created before implementation.

- 2026-12-20T00:25:03+01:00 — Three parallel subagents delivered disjoint tracks: (1) workspace_nodes_rpc.py, fuse/nodes_rpc.h, fuse/nodes.c, fuse/smoke_nodes_mount.py and admission-checked node storage tests; (2) briev/origin.bv, workspace_origin.py and 16 real-OpenSSL Ed25519 tests; (3) workspace_isolation.py, workspace_session.py and 25 scrubbed-environment, UID-drop, rlimit, bubblewrap, Landlock and cleanup tests. The primary agent integrated node_propose/node_commit and node receipts into workspace_broker.py, added signed-origin startup (--origin-grant/--origin-public-key/--session-nonce) with exact deadline/scope derivation, extended audit fields for session_id/launcher_id, installed nerfs-nodes-mount and nerfs-session, and wrote architecture/README/VM documentation. Two real defects found by the QEMU smoke are filed and fixed: NERFS #3 (node mount root was 0500 under default_permissions, blocking create/unlink/rename) and NERFS #4 (rename JSON packet carried an unknown contents field and was rejected). Pre-commit verification: make test passed 139 tests; Briev builds six modules with 29 project-owned proofs (session 7, workspace 5, scope 5, nodes 4, audit 3, origin 5); Praetor validate --warn reports zero failures; ruff check and shell syntax checks passed; staged install smoke and disposable QEMU smoke exercised both graphs, record mount, multi-node mount/RPC, signed-origin session cleanup/replay rejection and scoped broker/audit paths. External final evidence will be collected under /tmp/nerfs-multi-node-signed-isolation-evidence.
