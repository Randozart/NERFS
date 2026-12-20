---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T08:40:59+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "f3dbfb66e0a9f65d4a64c153af461e8a994c02d2"
supersedes: []
superseded_by: []
related: ["docs/plans/2026-12-19-233815-multi-node-signed-isolation.md,docs/architecture/security.md,docs/architecture/broker.md,docs/architecture/incident-access.md"]
---

# session-read-origin-isolation

## Purpose

Close the next production-boundary gaps: enforce Briev-owned live read authorization and per-connection session capabilities across broker and FUSE handles, move origin verification to a broker-issued challenge with an enrolled Ed25519 trust store and hash-chained audit evidence, and add seccomp plus composable bubblewrap+Landlock isolation.

## Approach and alternatives

Run three parallel subagents with disjoint file ownership: (1) read authorization, per-connection bearer capability/inherited FD binding, and FUSE expiry/rename/unlink checks plus focused tests; (2) origin trust-store enrollment/revocation, broker challenge helpers, signed/keyed audit hash-chain verification and tests; (3) raw-BPF seccomp generation and actual kernel tests, plus allowing and verifying Landlock inside bubblewrap. The primary agent owns the plan, workspace_session integration, broker trust/challenge wiring, Makefile/install and VM smoke updates, docs and final validation. Preserve legacy unscoped/single-key lab paths explicitly, but make the signed session path require the new controls.

- Adding only a Python if-check around snapshot was rejected because FUSE held handles and pre-expiry snapshots would keep serving data. A launcher-supplied public key was rejected as an origin trust anchor because the same launcher could choose it. Relying on bubblewrap alone for syscall restriction was rejected because mount, ptrace, bpf and namespace syscalls need an explicit seccomp layer. Skipping audit chaining was rejected because a local append-only log otherwise gives no tamper evidence.

## Scope and documentation

New Briev read-policy module or read exports, broker read gates and client/FUSE bind/read checks, session token/capability plumbing, trust-store and challenge APIs, audit hash-chain/export verification, seccomp filter generator and bwrap+Landlock composition, tests/smokes/Makefile/install/VM/docs/CHANGES/ISSUES. No production host data or real credentials.

## Verification

- Compile all Briev modules with --verify-bodies; focused tests for read denial after expiry/revocation, held FUSE handles, token-bound connections, challenge replay/unenrolled/revoked keys, audit chain tamper, seccomp-blocked syscalls and bwrap+Landlock observation; make test; make smoke-install; separate-UID broker expiry smoke; signed-session smoke; QEMU smoke; Praetor; managed Ruff/Bandit/ShellCheck; source-bound evidence; commit and push increments to origin/master as Randy Smits-Schreuder Goedheijt <randozart@gmail.com>.

## Results and evidence

Three parallel subagents delivered disjoint read/session, origin/trust/audit and
seccomp/isolation tracks. The primary agent integrated them into
`workspace_session.py`, `workspace_broker.py`, the Makefile/install target, VM
staging, fixture smoke and architecture docs.

Implemented behavior:

- `briev/access.bv` owns live protected-read decisions; the broker rechecks
  record snapshots and node list/read at operation time and exposes a
  content-free `read_check`.
- Per-connection session capabilities use a random 32-byte token, an
  owner-only broker startup file and a sealed inherited memfd passed as
  `NERFS_SESSION_TOKEN_FD`; the token value is not logged or placed in the
  environment. FUSE record/node adapters bind every connection and recheck
  held handles, returning `EACCES` after expiry/revocation and `ENOENT` for a
  renamed or unlinked node.
- `workspace_trust.py` adds canonical owner-only enrolled-key storage,
  enrollment/rotation/revocation, broker-issued challenges and one-time
  challenge consumption. The trust-store broker path requires a session
  token, verifies before binding sockets and rejects mixed/direct key flags.
  Direct/ephemeral key mode remains an explicitly documented lab fallback.
- `workspace_audit.py` chains records with SHA-256 `previous_hash` and
  `record_hash`, verifies complete logs on read and rejects caller-supplied
  chain fields. The chain is unkeyed; whole-tail truncation still requires an
  externally retained head.
- `workspace_seccomp.py` generates classic-BPF filters for x86_64/aarch64.
  `nerfs-session` enables seccomp by default (`--no-seccomp` is an explicit
  diagnostic opt-out), and bubblewrap composes Landlock plus seccomp through
  an inner `setpriv` after namespace setup.

Affected contracts and docs: `Makefile`, `README.md`, `briev/README.md`,
`fuse/README.md`, `vm/README.md`, `CHANGES.md`, `docs/architecture/README.md`,
`broker.md`, `security.md`, `writes.md` and `incident-access.md`.

Pre-freeze verification: the full suite passed 194 tests; staged
`make smoke-install` passed static/live mounts, interactive handoff, workspace
and multi-node consoles; the disposable QEMU smoke printed `NERFS_VM_PASSED`
after challenge-origin startup, inherited token binding, seccomp `ptrace`
denial, audit-chain verification and wrong-nonce/wrong-UID replay rejection;
managed Ruff, Bandit (medium/high), Praetor and shell syntax checks passed.
The external sibling Briev compiler changed its verifier count during this
work (session trace now reports 11 own proofs instead of 7); `test_briev.py`
now requires at least seven own proofs and still rejects unproved targeted
functions, rather than pinning a fragile exact verifier total.

Final source-bound evidence is collected on the final committed tree under
`/tmp/nerfs-session-read-origin-isolation-evidence`.

Remaining limits are explicit: no WSL/Wine facade, no hardware-bound key, no
trusted operator display, no independent recovery plane, and no keyed audit
root or external chain-head retention policy. The lab uses software keys and
synthetic fixtures, never production credentials or host data.

## Change history

- 2026-12-20T08:40:59+01:00 — Plan created before implementation.
- 2026-12-20T09:25:00+01:00 — Three subagent tracks integrated; full tests,
  staged install/FUSE smokes, QEMU isolated smoke and static checks passed on
  the pre-freeze tree. Final source-bound evidence location recorded above.
