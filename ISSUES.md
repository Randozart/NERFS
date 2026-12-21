# Issues

## 2026-12-19 12:23 CET

Praetor reported cognitive complexity 25 in Session.step. Separating literal
navigation and using early returns brought validation back to green.

The evidence runner resolves HEAD even in all-source mode. This new repository
has no commits. Use an external verification copy with an empty baseline and
compare all working files before and after the checks.

## 2026-12-19 12:39 CET

Praetor flagged nested loops in the compass checks and complexity in navigation.
Separated transcript sampling from route comparison and used early returns.

## 2026-12-19 14:57 CET

The compiler skipped verification of transitions using strings. Splitting decoding from numeric progression enabled proof of the step contract. The decoder and stateful trace remain outside the verifier's model. The local build also reports an unproved standard-library double_mantissa_val condition, an implicit termination warning and a linker target-triple warning. The trace stops when arguments run out in the tested cases. The standard library path must point to lib, not lib/std.

## 2026-12-19 15:19 CET

Reproduced two issues on the Briev checkout at f14bb8549 and verified that both reports were open.

- [Briev #312](https://github.com/Randozart/briev-lang/issues/312) tracks an integer-only definition that fails with `--no-std` because CLI helpers reference missing functions.
- [Briev #313](https://github.com/Randozart/briev-lang/issues/313) tracks the earlier mantissa warning. The reduced contract proves with decimal bounds and remains unproved with equivalent constant shifts.

The trace still uses the normal standard library. The verifier checks the numeric session transition separately from the imported mantissa function. Neither report establishes a runtime arithmetic error.

## 2026-12-19 15:53 CET

[Briev #318](https://github.com/Randozart/briev-lang/issues/318) tracks a verifier skip when a parameter shadows a global. Two standalone builds produced the same runtime output but different proof counts. Naming the navigation parameter `location` and the global `position` restored verification.

## 2026-12-19 16:02 CET

[Briev #319](https://github.com/Randozart/briev-lang/issues/319) records two unproved loop exit conditions from std/string.bv. A standalone build reproduced both diagnostics and returned the expected values for four example strings. The release compiler reported stale sources, so verification used the current debug build.

## 2026-12-19 16:40 CET

[Briev #320](https://github.com/Randozart/briev-lang/issues/320) tracks skipped numeric proofs for first-match tables. A standalone guard and table printed the same result on 611ca0f22. Only the guard proved. Converting the seven numeric bodies together reduced the project proof count from seven to zero.

## 2026-12-19 16:51 CET

[NERFS #1](https://github.com/Randozart/NERFS/issues/1) records a missing
opendir check. At 8397339, a fresh read-only root directory open succeeded
after withdrawal even though enumeration failed. The local adapter now
checks the lease on directory open. The root remains available to stat.

## 2026-12-19 17:02 CET

[NERFS #2](https://github.com/Randozart/NERFS/issues/2) records a missing
final lease check in getattr at f1a1e97. An injected expiry during owner
lookup allowed an in-flight reply to succeed. Requests started after
withdrawal already failed. The callback now discards the pending result.

## 2026-12-19 19:39 CET

[Briev #324](https://github.com/Randozart/briev-lang/issues/324) records an
intermittent shared-library SIGSEGV when an exported defn calls a `txn` with a
`String` parameter that reads the string inside the transaction. The minimal
reproducer crashed 13/40 fresh processes on the current debug compiler and
16/40 on the release compiler. The workspace policy uses bounded recursive
scans for string validation until the compiler defect is fixed.

## 2026-12-19 19:48 CET

[Briev #325](https://github.com/Randozart/briev-lang/issues/325) records that
`brievc fmt` strips SPDX headers, doc comments and ordinary comments, and that
`fmt --check` failed to re-parse the formatted `briev/session.bv` output under
the parser complexity limit. The workspace policy source remains
hand-formatted with its license and intent comments intact.

## 2026-12-20 00:18 CET

[NERFS #3](https://github.com/Randozart/NERFS/issues/3) records the
multi-node mount root being reported with mode `0500` under
`default_permissions`. The first QEMU run after integration accepted the
mount and reads, but a workspace-UID `O_CREAT` on a missing node failed with
EACCES before the FUSE `create` callback could submit a broker proposal;
unlink and rename would fail for the same reason. `fuse/nodes.c` now reports
the flat writable root as mode `0700`. The host unit suite, staged smoke and
disposable QEMU run cover the corrected create/write/rename/unlink flow.

## 2026-12-20 00:22 CET

[NERFS #4](https://github.com/Randozart/NERFS/issues/4) records the C
node RPC rename packet adding both `target` and an unknown empty `contents`
field. The strict `parse_node_proposal` parser correctly rejected the shape
as `invalid`, so mounted rename failed with EINVAL before operator approval.
`fuse/nodes_rpc.h` now makes the rename, truncate and content branches
mutually exclusive.

## 2026-12-20 09:20 CET

No new confirmed NERFS functional defect was found in the read, session,
trust-store or seccomp increment. The audit hash chain is deliberately
unkeyed: it detects edits, reordering, insertion and middle deletion, but a
whole-tail truncation is only detectable against an externally retained
chain head. No external head-retention mechanism exists yet.

During this work the sibling Briev verifier began reporting 11 own proofs
for `briev/session.bv` instead of the previous 7. `test_briev.py` now
requires at least the seven baseline proofs and still rejects unproved
targeted functions, rather than pinning a verifier-version-specific total.

## 2026-12-20 10:16 CET

The trust and audit operational increment found no new confirmed functional
defect. Audit records now have signed checkpoints that detect whole-tail
truncation and rollback when a newer operator-retained checkpoint exists.
The underlying log chain and checkpoint signatures still use software Ed25519
keys, and losing or replacing the external checkpoint file remains outside
the local verifier's detection. Automatic remote checkpoint retention,
reconciliation, key rotation policy for the external pin, and device-bound
checkpoint signing remain open operational work.

## 2026-12-20 09:36 CET

[NERFS #5](https://github.com/Randozart/NERFS/issues/5) records one
transient QEMU TCG timeout while starting the record-mount broker: the
30-second readiness budget expired while the broker process was still alive,
then the context manager waited 20 more seconds before SIGKILL. An immediate
rerun against the same staged binaries printed `NERFS_VM_PASSED`. The issue
tracks measuring/raising the guest startup budget or emitting bounded broker
progress before socket bind; no production deadlock has been established.

## 2026-12-20 12:19 CET

The full staged VM run at `8385267` passed the mounted node and
lease checks associated with NERFS #1–#4. The broker readiness and
replay rejection phases passed with separate bounded waits and
explicit rejection checks. This covers the failure sites reported
in NERFS #5 and #6. It is one passing rerun under TCG.

## 2026-12-20 14:40 CET

The fixes recorded above for NERFS #1–#4 are present. The focused
filesystem VM covers lease withdrawal, native mounts, nested history,
and Vim. The full broker VM separately reproduced readiness and replay
timeouts after the harness changes. NERFS #5 and #6 still track those
failures. All six GitHub records are open.

## 2026-12-21 12:44 CET

Reconciled NERFS #1–#8 against the current tree and verification results.

- NERFS #1 and #2: the live mirror rejects new directory opens and rechecks
  non-root metadata after the first lease check. Callback tests cover injected
  expiry/withdrawal and the mounted expiry/revoke smokes exercise the same
  paths through Linux.
- NERFS #3 and #4: the writable node mount reports an owner-writable `0700`
  root, and the C proposal builder emits mutually exclusive fields for rename,
  truncate and payload kinds. The full QEMU guest passed mounted create, write,
  rename, unlink and direct RPC checks.
- NERFS #5 and #6: the guest harness uses bounded 60-second broker readiness
  and 45-second replay waits with process-state diagnostics, and the complete
  guest passed both readiness and replay rejection for UID 1 and UID 2.
- NERFS #7: the selector wakeup fix passed, and the full run exposed a second
  SIGINT finalization race. `workspace_broker.main` now sets SIGINT to ignored
  when it exits normally. The 40-iteration delayed-signal stress run and the
  full guest repeated-interrupt check passed.
- NERFS #8: fixed in `a4456bb`; native descriptor close commits staged bytes
  and the mounted regression covers plain `cp`, duplicate close, stale close
  and readback.

These results resolve NERFS #1–#8 on the verified source state.
