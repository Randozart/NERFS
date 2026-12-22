# Changes

## 2026-12-19 12:23 CET

Added the synthetic namespace in nerfs.py, the Absinthe gate and lease in
absinthe.py, and deterministic scenarios in test_absinthe.py. The Makefile
provides `make demo` and `make test`. See the [walkthrough](README.md) and
[implementation log](docs/plans/2026-12-19-122209-absinthe.md).

## 2026-12-19 12:39 CET

Replaced the direct indulge gate with a glade, absh and the fairy journey.
fairy.py holds the compass rules, absinthe.py verifies the key and nerfs.py
separates the mirror rooms. Updated the walkthrough and test_absinthe.py.
See the [implementation log](docs/plans/2026-12-19-123755-green-fairy.md).

## 2026-12-19 12:59 CET

Added the [architecture](docs/architecture/README.md), threat model and
evaluation plan. Linked them from the walkthrough and clarified that seven
diverted routes share one mirror graph. Runtime behavior is unchanged.

## 2026-12-19 13:06 CET

Documented [rituals and the Totem](docs/architecture/rituals.md) and a
[three-question bridge](docs/architecture/bridge.md). Linked both from
the architecture and walkthrough and extended the proposed operator trial.
The simulator is unchanged.

## 2026-12-19 13:19 CET

Added the [incident-access design](docs/architecture/incident-access.md)
and outage exercises. Clarified the laptop Totem, optional rituals and
independent recovery exception across the architecture docs. No runtime edits.

## 2026-12-19 14:57 CET

Started local Git history with the Python baseline. Added the [Briev trace](briev/README.md), Makefile build and six integration tests. DeepSeek V4.1 Flash proposed the transitions and test cases. The integrated version separates numeric contracts from decoding and handles pending prompts before passage. Use `make briev` and `make test`.

## 2026-12-19 15:19 CET

Added deterministic `take-id` and simulated verdicts to briev/session.bv. Extended test_briev.py to cover cancellation, repeat probes and both gates on all knight routes. DeepSeek Flash proposed guard and test cases. The integrated version limits cancellation and free retries to pending prompts. See the [trace guide](briev/README.md) and [Briev reports](ISSUES.md). Verified with `make briev` and `make test`.

## 2026-12-19 15:45 CET

Added deterministic lease expiry and revocation to [the Briev trace](briev/README.md). DeepSeek Flash suggested a bounded countdown and boundary tests. The integrated version clears time on revocation and compares both synthetic destinations against Python. The test harness checks three local numeric proofs. Run `make briev` and `make test`.

## 2026-12-19 15:53 CET

Applied GPL-2.0-only to the project and pinned the existing author identity locally. Added [Briev room navigation](briev/README.md) with separate lease and position state. DeepSeek Flash suggested graph separation and boundary cases. Added Python comparisons, expiry and fresh-entry tests in test_briev.py. Verified with `make briev` and `make test`.

## 2026-12-19 16:02 CET

Added [read-only fixture commands](briev/README.md#read-only-fixtures) in briev/session.bv and five tests in test_briev.py. DeepSeek Flash proposed graph-specific identifiers and boundary cases. All reads resolve to synthetic literals. Used `make briev` and `make test` with the current debug compiler.

## 2026-12-19 16:22 CET

NERFS stands for Non-Euclidean Reactive File System. Added four configurable Briev chess routes and a [Linux mirror](fuse/README.md) with a staged installer. DeepSeek Flash contributed route design and callback test suggestions. The integrated version uses relative directions and an extra bishop stage. Verified with `make test`, a staged install, sanitizer checks and a temporary FUSE mount. The mounted image is static and contains only public synthetic data.

## 2026-12-19 16:32 CET

Published the GPLv2-only baseline at 3ff856d. Added a local [live mirror](fuse/README.md#leased-mounts) with the Briev policy linked into FUSE. DeepSeek Flash suggested direct I/O and stale descriptor checks. Verified with make test, sanitizer checks and three staged smoke tests covering static access, withdrawal and expiry.

## 2026-12-19 16:42 CET

Adopted Briev literal matches and first-match tables outside the seven
verified numeric definitions. Added private and shared mapping probes,
including a resident reader, to the staged Linux smoke tests. Interrupted
read callbacks now clear the copied range on denial.

## 2026-12-19 16:51 CET

The live mirror checks directory opens and rechecks listing and symlink
replies before returning them. Mounted tests now cover held directories,
an O_PATH symlink, relative traversal and ordinary directory opens.

## 2026-12-19 17:02 CET

Recheck non-root metadata before replying and clear interrupted results.
The Linux smoke tests now cover stat, lstat and fstat through both cutoffs,
including the root metadata exception used for cleanup.

## 2026-12-19 17:25 CET

Added `make smoke-install` to stage the package and run the static,
withdrawal and expiry checks against the installed mirror.

## 2026-12-19 17:41 CET

The FUSE adapter can mount a leased synthetic cellar as well as the mirror.
The build checks both Briev traces and gives each graph independent fixture
IDs. The staged smoke target covers both graphs through both cutoffs.

## 2026-12-19 17:45 CET

Installed the Absinthe lab launcher. A completed passage mounts its
selected public graph and preserves the original lease start time. The
staged smoke suite covers both interactive journeys and their teardown.

## 2026-12-19 17:49 CET

Added an isolated QEMU smoke test for both leased graphs. The guest verifies
fixture reads and withdrawal with the staged filesystem adapter.

## 2026-12-19 17:52 CET

Added a transactional synthetic record store and documented its commit and
retry semantics. Tests cover lease loss, process interruption and receipt
recovery.

## 2026-12-19 17:55 CET

Installed the synthetic workspace console, with terminal approval for
record replacement and a separate receipt query. The staged smoke tests
exercise the console through a controlling terminal.

## 2026-12-19 18:11 CET

Added an installed local broker for one synthetic record. Separate Unix
socket roles bind one-shot approval to distinct peer UIDs and both live
connections. The operator can inspect, withdraw and recover receipts.

## 2026-12-19 18:14 CET

Installed a client for the synthetic broker. It keeps its connection
through approval and commit and reports when the operator needs to
recover a receipt.

## 2026-12-19 18:33 CET

Added a separate FUSE mount for the synthetic workspace record. Writes
remain per-handle until an explicit sync submits the exact replacement
to the broker. The VM harness exercises the staged writable mount under
a different guest UID from the operator.

## 2026-12-19 19:39 CET

Moved the synthetic workspace broker's authorization lifecycle and record
transition policy into [briev/workspace.bv](briev/workspace.bv), compiled as a
C-callable shared library. Briev now owns pending/approved/committing phases,
approval binding, 60-second deadlines, connection withdrawal, one-shot commit
rechecks, request validation and record replay/conflict decisions. Python
adapts Unix peer tokens, clocks, JSON and SQLite transactions without keeping
a second policy state machine. Added direct compiled-policy tests, installed
the library beside the adapters, and staged `_ctypes`/libffi in the VM smoke.
DeepSeek Flash supplied an independent design brief for the phase model and
boundary test matrix. Verified with 44 tests, five workspace Briev proofs,
staged install smoke, real 60-second broker expiry, isolated QEMU writable
mount and Praetor. Recorded the Briev String-in-txn crash in
[Briev #324](https://github.com/Randozart/briev-lang/issues/324) and the
formatter comment-loss defect in
[Briev #325](https://github.com/Randozart/briev-lang/issues/325).

## 2026-12-19 23:19 CET

Added launcher-assigned workspace scope and durable audit to the broker, plus
a standalone multi-node synthetic store. Three parallel subagents produced the
disjoint Briev policy tracks: [scope.bv](briev/scope.bv) for exact/prefix
operation grants, use budgets, deadlines and revocation; [nodes.bv](briev/nodes.bv)
for node name/payload validation, canonical request keys, replay and generation
transitions; and [audit.bv](briev/audit.bv) for audit vocabulary and strict
UTF-8 validation. The primary agent integrated them into `workspace_broker.py`,
added rechecking of scope liveness during armed commit admission, added the
`--workspace`/`--allow-operation`/scope/audit CLI surface, and installed
`nerfs-nodes` for create/replace/append/truncate/rename/delete with durable
receipts and serialized SQLite writers. Fixed a repeated-`SIGINT` cleanup race
that could leave a stale broker socket. Verified with 74 tests, 24 local Briev
proofs, staged install smoke, real 60-second broker expiry, and the isolated
QEMU scoped-broker/audit/repeated-interrupt run (`NERFS_VM_PASSED`). The
multi-node store is currently a library/console milestone; broker/FUSE routing
to multiple nodes remains follow-up work.

## 2026-12-20 00:23 CET

Integrated the multi-node signed-isolation increment. Three parallel
subagents produced disjoint policy/adapters: [briev/origin.bv](briev/origin.bv),
[workspace_origin.py](workspace_origin.py) and real-OpenSSL Ed25519 tests;
[workspace_nodes_rpc.py](workspace_nodes_rpc.py), [fuse/nodes_rpc.h](fuse/nodes_rpc.h),
[fuse/nodes.c](fuse/nodes.c) and a mounted node smoke; and
[workspace_isolation.py](workspace_isolation.py), [workspace_session.py](workspace_session.py)
with scrubbed-environment, distinct-UID, rlimit, bubblewrap and Landlock
tests. The primary agent wired node RPC/commit routing into
[workspace_broker.py](workspace_broker.py), added signed broker startup
(`--origin-grant`, `--origin-public-key`, `--session-nonce`) with exact
scope/deadline derivation, and added origin/session fields to the audit
schema. Briev now builds six modules (29 project-owned proofs total);
`nerfs-nodes-mount` and `nerfs-session` are installed alongside the existing
record path and `nerfs-nodes` console.

The VM smoke now covers multi-node mount create/write/fsync approval, dirty
close, denial, stale generation, rename, unlink, direct RPC append/truncate/
delete, remount persistence, and signed `nerfs-session` distinct-UID
execution with audit metadata and replay rejection. A real VM defect was
filed as [NERFS #3](https://github.com/Randozart/NERFS/issues/3): the node
mount root was reported as mode 0500 under `default_permissions`, preventing
create/unlink/rename callbacks from being reached. It is fixed by mode 0700
for the writable flat namespace. [NERFS #4](https://github.com/Randozart/NERFS/issues/4)
records the C node RPC rename packet also appending an unknown empty
contents field; the strict parser rejected it as invalid. The proposal kind
branches are now mutually exclusive. Documentation now states plainly that
software keys, optional namespaces/Landlock and the lab session are not
hardware identity, a WSL/Wine boundary, a trusted display or an independent
recovery path.

## 2026-12-20 09:20 CET

Added the read-origin-isolation increment. A new Briev policy module
`briev/access.bv` owns live protected-read decisions for record snapshots and
node list/read; the broker rechecks that decision at operation time and
exposes a content-free `read_check` command. The record and node FUSE mounts
bind a per-connection bearer capability before commands and revalidate live
reads on held handles: expiry/revocation returns `EACCES`, and renamed or
unlinked nodes return `ENOENT`. `workspace_session_binding.py` generates the
32-byte token, stores it owner-only for broker startup and passes a sealed
memfd to the child through `NERFS_SESSION_TOKEN_FD`.

Replaced launcher-chosen keys as the default trust path with an enrolled
Ed25519 trust store and broker-issued challenges (`workspace_trust.py`). The
broker persists a fresh nonce/session/client-UID window before binding any
socket, verifies the launcher's signed grant against the active enrolled key,
consumes the challenge once and only then serves. Explicit direct/ephemeral
key mode remains an acknowledged lab fallback. Audit records are now
SHA-256 chained through `previous_hash` and `record_hash`; reads verify the
full chain. The chain is unkeyed, so whole-tail truncation still requires an
externally retained chain head.

Added classic-BPF seccomp generation (`workspace_seccomp.py`) with
architecture/ABI checks, syscall denylist, namespace-flag filtering and
`clone3` `ENOSYS` fallback. Seccomp is on by default for `nerfs-session`;
`--no-seccomp` is an explicit diagnostic opt-out. Bubblewrap composes
Landlock and seccomp via an inner `setpriv`, while setpriv mode composes them
directly. The install target and VM staging now carry the new modules,
libraries and installed `libnerfs-access.so`.

Verification: full suite passed 194 tests; staged install/FUSE smokes passed;
the disposable QEMU smoke printed `NERFS_VM_PASSED` after challenge origin,
token binding, `ptrace` seccomp denial, audit-chain verification and replay
rejection; managed Ruff, Bandit (medium/high), Praetor and shell syntax checks
passed. The guest does not claim hardware identity, a WSL/Wine boundary,
trusted display or independent recovery.

## 2026-12-20 10:16 CET

Added operational trust and signed-audit controls. `workspace_origin.py`
now exposes generic Ed25519 message signing/verification for domain-separated
documents while preserving origin-grant behavior. `workspace_trust.py`
supports temporary materialized historical keys, including revoked keys for
checkpoint continuity checks. `workspace_audit.py` now defines canonical
owner-only `AuditCheckpoint` records, domain-separated Ed25519 signing,
signature verification, genesis initialization, forward-only checkpoint
updates, and prefix verification against the full verified log.

Installed operator commands are now part of the package:

- `nerfs-trust keygen|enroll|revoke|list|verify-grant` manages enrolled
  Ed25519 keys and verifies signed grants without Python shell snippets.
- `nerfs-audit head|init|checkpoint|verify|verify-chain` inspects chain heads,
  initializes signed genesis pins, updates forward checkpoints, verifies
  checkpoint signatures/trust-store keys and rejects rolled-back log copies.

The broker accepts `--audit-checkpoint`, `--audit-public-key` and
`--audit-log-id`. Trust-store sessions with `--audit-log` must supply a
checkpoint; the broker verifies its signature and log prefix before binding
sockets. `nerfs-session` accepts `--audit-checkpoint`, requires it for
trust-store audit sessions, rejects missing/unsafe checkpoint files, passes
the verification anchor to the broker, and updates the signed checkpoint after
a clean broker shutdown. The VM smoke initializes a checkpoint, verifies its
post-session head, and confirms an empty/truncated log copy fails against it.
The raw audit chain remains unkeyed; with software keys, external retention of
the signed checkpoint is still required for rollback detection outside the
affected host.

## 2026-12-20 14:40 CET

The standalone filesystem now mounts configurable graph views with
synthetic files, portals, and callback rules. Native mounts support
durable writes, directory and file moves, and open-handle identity
across moves. Branches keep a local base snapshot with a sparse
copy-on-write overlay. Named snapshots preserve nested and empty
directories through export, merge, and restore. The native commit feed
supports operation and path selectors.

The focused VM run at `8a61a11` exercised a subtree move with an open
writer, a nested Vim save, unmount and remount, and native snapshot,
merge, and restore through the CLI. The full broker VM still has open
timing reports. [Filesystem usage](fuse/README.md#configurable-read-only-projections)

## 2026-12-21 12:44 CET

Made native graph descriptor close publish staged bytes through the same
transaction path as `fsync` (NERFS #8), while keeping stale-writer and
single-commit checks. The mounted regression now covers plain `cp`, duplicate
descriptors, close-only stale rejection, and readback.

Reconciled the remaining open issue reports against the current tree. The
callback and staged mount checks cover live directory opens and metadata
rechecks after expiry or withdrawal (#1 and #2). The full QEMU guest covers
writable node-mount creation, rename and unlink with the corrected RPC packet
shape (#3 and #4), broker readiness and replay rejection (#5 and #6), and
cooperative shutdown (#7).

The full guest run exposed one additional shutdown race in #7: a second SIGINT
arriving during Python finalization could terminate a cleanly stopped broker
by signal. `workspace_broker.main` now ignores SIGINT after the main loop
returns, and `test_broker_startup.py` retains the normal-shutdown invariant.
Verification passed 227 unit tests, the C callback tests, all five staged
FUSE modes including expiry and revocation, a 40-iteration delayed-SIGINT
stress run, and the complete staged QEMU guest.

## 2026-12-22 09:33 CET

Added `vm/quick-test.sh` as a one-command wrapper for the isolated guest. It
builds and stages the current checkout, discovers the running kernel, supports
focused, full, Vim and benchmark modes, and cleans up its temporary staging
directory. Staging and the guest initramfs work directory use
`/scratch/briev-builds` when available, falling back to `$TMPDIR` otherwise.
The focused guest run printed `NERFS_VM_PASSED`.
