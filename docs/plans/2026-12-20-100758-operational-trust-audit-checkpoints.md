---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T10:07:58+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "683a3fd5cb3957f67f1f95dc72754fd1a646b7f5"
supersedes: []
superseded_by: []
related: []
---

# operational-trust-audit-checkpoints

## Purpose

Make the lab trust and audit path operationally usable by adding an installed trust-management CLI, Ed25519-signed audit checkpoints, rollback/prefix verification before broker sockets bind, and automatic session checkpoint updates.

## Approach and alternatives

Extend workspace_audit with canonical owner-only signed checkpoint records and chain-prefix verification; expose generic Ed25519 message helpers from workspace_origin; add materialized trust-store public-key lookup; add nerfs-trust and nerfs-audit CLIs; require signed audit checkpoints for trust-store sessions with audit; verify pinned checkpoints before broker sockets and update them after clean broker shutdown. Keep software keys and external checkpoint storage limits explicit.

- Kept signing in the existing OpenSSL Ed25519 path and added generic
  domain-separated message helpers rather than introducing a second crypto
  library. Checkpoint files are canonical owner-only JSON; a signed checkpoint
  detects rollback relative to an externally retained checkpoint, but it
  cannot protect against deletion/replacement of that external pin by an
  attacker who controls it.
- Required checkpoints for trust-store sessions with audit logging instead of
  silently keeping the old unkeyed-only mode. Direct/ephemeral sessions stay
  as an explicit lab fallback, and checkpoint options require a stable
  configured signing key.
- Added explicit `nerfs-trust` and `nerfs-audit` operator commands rather
  than requiring Python invocation for key enrollment, revocation, grant
  verification, checkpoint initialization/update or verification.

## Scope and documentation

`workspace_origin.py` generic raw Ed25519 helpers; `workspace_trust.py`
materialized historical key lookup; `workspace_audit.py` checkpoint schema,
signing, prefix verification and update rules; `workspace_broker.py`
pre-socket checkpoint verification and options; `workspace_session.py`
checkpoint requirements and post-shutdown updates; new
`workspace_trust_cli.py` and `workspace_audit_cli.py`; Makefile install and
VM staging; `fuse/smoke_origin_session.py`; README, architecture security,
broker, incident-access, FUSE, VM, CHANGES, ISSUES and this plan.

## Verification

- Add checkpoint tamper/rollback/prefix, trust CLI, audit CLI, broker pre-bind verification and session update tests; run make test, make smoke-install, QEMU smoke with initialized and updated checkpoint, Ruff, Bandit, Praetor, shell syntax, source-bound evidence; commit and push as Randy Smits-Schreuder Goedheijt <randozart@gmail.com>.

## Results and evidence

Implemented:

- `AuditCheckpoint` records bind a bounded log label, entry count and chain
  head with a domain-separated Ed25519 signature. Files are canonical,
  owner-only and atomically replaced; `initialize_checkpoint` only creates an
  empty genesis pin, while `update_checkpoint` verifies the prior signature
  and log prefix before moving forward.
- `nerfs-trust` now installs as an operator command for `keygen`, `enroll`,
  `revoke`, `list` and `verify-grant`; `nerfs-audit` installs for `head`,
  `init`, `checkpoint`, `verify` and `verify-chain`.
- The broker verifies checkpoint signature, log label and chain prefix before
  binding sockets; trust-store sessions with audit logging now require a
  checkpoint. `nerfs-session` requires an existing checkpoint in this mode,
  passes the anchor to the broker, and updates the signed checkpoint after a
  clean broker shutdown. A truncated or rolled-back log fails at broker
  startup or checkpoint update.
- Tests cover genesis initialization, forward updates, rollback/short logs,
  tamper, label/key mismatch, key rotation, unsafe file modes/symlinks,
  operator CLI success paths, broker pre-bind verification, session update and
  revoked historical trust keys. Pre-freeze verification passed: `make test`
  (207 tests), `make smoke-install`, the disposable QEMU smoke
  (`NERFS_VM_PASSED` with checkpoint initialization/update/rollback checks),
  installed `nerfs-trust`/`nerfs-audit` CLI execution, managed Ruff, Bandit
  (`-ll -ii`), Praetor (`--warn`) and shell syntax checks. Final source-bound
  evidence will be collected on the frozen commit under
  `/tmp/nerfs-operational-trust-audit-evidence`.

Remaining limits: raw chain remains unkeyed, checkpoint storage/retention and
reconciliation outside the affected host remain operator responsibilities,
and software Ed25519 keys are not hardware-bound identity. No production
credentials or host data are used.

## Change history

- 2026-12-20T10:07:58+01:00 — Plan created before implementation.
- 2026-12-20T10:16:06+01:00 — Implemented signed audit checkpoints, trust/audit CLIs, broker pre-bind verification and session checkpoint updates; pre-freeze tests passed 207 tests.
