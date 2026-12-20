# Threat model and authorization contracts

[Architecture](README.md) · [Evaluation](evaluation.md)

**Proposed requirements.** The simulator implements none of the host controls on this page.

## Assets and assumptions

Protect real file contents and metadata, privileged operations, authentication material, the integrity of authorization decisions and the operator's ability to identify the active target.

Assume an observer knows the source, compass and every insult. They can automate arbitrary input, observe the shell, control the facade or an L1 process, and claim any displayed path or username. A valid user can also make an honest mistake. A session might be taken over after login.

The initial experiment assumes a trustworthy host kernel, isolation runtime, launcher, broker, protected adapter and independent operator device. Compromise of those components, physical coercion and general availability under host exhaustion remain outside the experiment. Compromise of the protected workspace itself exposes the authority already granted to it. Scope and lifetime limit that exposure.

## Trust boundaries

| Caller | Permitted action | Authority withheld |
| --- | --- | --- |
| L0 facade or reflection | Use synthetic resources and request a fresh WSL launch through the facade | Direct broker requests, host mounts, inherited protected handles |
| L1 session | Run the ritual and request a named scope under its launcher-assigned identity | Self-asserted identity, approval, direct protected storage access |
| Trusted operator surface | Authenticate and approve a specific pending request, inspect or revoke a grant | Arbitrary access to resource contents |
| Broker | Evaluate policy and bind a grant to one newly isolated workspace | Shell interpretation and puzzle parsing |
| L2 adapter | Serve the approved resource and operation for the bound workspace | Ambient host access or selection by a display path alone |

### Grant lifecycle

```text
absent ── eligible request ──▶ pending ── verified approval ──▶ active
                                  │                              │
                             deny / timeout        expiry / revoke / disconnect
                                  ▼                              ▼
                                closed ◀─────────────────────────┘
```

A closed request cannot be reused. A new request starts from the beginning. An implementation must enforce all of the following.

1. **Origin.** The launcher binds the request to a live WSL session using host-enforced identity. Environment variables, process names, prompt strings and the ritual supply no identity evidence.
2. **Approval.** The trusted surface shows the broker's target, principal, allowed operations, session identifier and expiry. Confirmation applies to that request once. A paper compass suggests a route. It cannot confirm what the broker actually granted.
3. **Scope.** Before releasing data, the adapter requires a live grant for the requesting workspace, graph, resource and operation. A matching path in a different graph conveys no rights. Restrict the first prototype to reads of synthetic fixtures.
4. **Lifetime.** At or beyond the deadline, on revocation, on loss of the trusted connection or on broker restart, deny further protected operations. Use a host-controlled clock and explicitly test suspend and resume. Shell activity cannot extend the grant.
5. **Failure.** An unavailable decision or missing trusted indication leaves access closed. The trusted surface reports the failure. No protected operation can be reinterpreted as a successful mirror operation.
6. **Evidence.** Record request ID, session ID, scope, decision, time and revocation reason in a host-controlled audit sink. Exclude passwords, mash text, raw keystrokes, grant material and file contents. Decide retention and access policy before collecting real operator data.

### Expiry during work

Suppose an administrator opens a file one second before expiry and reads again two seconds later. The second read must yield no new protected bytes. A pathname check alone cannot establish that property. Test open descriptors, inherited handles, mappings, caches and in-flight requests. If the adapter cannot enforce the boundary, narrow the interface or discard the workspace. Bytes already delivered cannot be recalled.

Real writes remain outside the first prototype. Before enabling them, define a commit point, cancellation semantics and an independently visible outcome for interrupted operations. An operator must never have to guess whether a repair landed on the intended machine.

### Recovery

A missing device, stale indication or suspected takeover should stop protected work. Revoke the workspace through the trusted control surface and start a fresh WSL session. If the control surface itself is unavailable, the lab can be discarded. The [incident-access proposal](incident-access.md) restricts WSL-only entry to normal and degraded workspaces. Independent console recovery has a separate policy for restoring the control plane. It cannot grant an ordinary workspace or be invoked by a secret shell response. The grant lifecycle above still applies when the broker uses locally verified emergency policy.

## Limits of the illusion

Eight knight routes encode at most three bits of choice. Identical replies for a selected script establish only that those replies match. Timing, process state, external effects and the contents of a real workload may distinguish environments. Treat a distinguishable mirror as a failed deception experiment. Treat any unauthorized grant as a security failure even if nobody notices it.


## Lab signed origin and isolation boundary (20 December 2026)

The current lab now has two controls that were previously proposals. They
must not be read as production identity or a complete sandbox.

### Challenge-bound signed session grants

[workspace_trust.py](../../workspace_trust.py) stores enrolled Ed25519
launcher keys as owner-only canonical JSON with `active`/`revoked` status and
supports enrollment, rotation and revocation. In the trust-store path the
broker issues a fresh challenge containing session ID, 32-byte nonce, client
UID and boot-clock window before binding any socket. [workspace_session.py](../../workspace_session.py)
waits for that broker challenge, signs it with the enrolled launcher key and
writes the exact signed grant. The broker verifies the challenge and grant,
consumes the challenge once, and only then binds sockets or issues the Briev
scope.

[workspace_origin.py](../../workspace_origin.py) signs the canonical grant
with OpenSSL Ed25519. Signed fields bind workspace, operation scope, prefix
mode, use budget, client UID, session ID, nonce, boot-clock
issuance/deadline and the SHA-256 Ed25519 public-key ID.
[briev/origin.bv](../../briev/origin.bv) owns field bounds, fixed-width
lowercase-hex checks and the deadline/issued span. The grant format cannot be
widened by client JSON, and a grant from an earlier session or challenge is
rejected. The launcher-directed public-key mode remains only as an explicit
legacy lab fallback.

A private key file with mode `0600` is still software key material:
compromising the operator account or key file makes the signature forgeable,
and a key alone proves neither human presence nor enrollment of a particular
laptop. Ephemeral keys generated without `--trust-store` are explicitly
lab-only. Hardware-backed identity, a TPM-backed device role and a trusted
display outside the untrusted WSL/shell remain required before depending on
this for production incident access.

### Protected reads, session capability and audit evidence

[briev/access.bv](../../briev/access.bv) owns the live read decision for
record snapshots, node listings and node reads. The broker calls that export
at operation time instead of relying on startup scope. [workspace_session_binding.py](../../workspace_session_binding.py)
generates one random 32-byte session token, stores it owner-only for broker
startup and passes it to the child through an inherited memfd and the
`NERFS_SESSION_TOKEN_FD` descriptor. The broker requires an explicit `bind`
message before other client commands and tracks binding per connection. The
token value is never placed in the environment, audit records or logs.

The record and node FUSE adapters bind every new broker connection and call
`read_check` before returning cached size or bytes. A held file handle fails
after expiry or revocation; a held node handle also requires its original
name to still exist, so rename or unlink fails closed.

[workspace_audit.py](../../workspace_audit.py) chains each canonical record
with SHA-256 `previous_hash` and `record_hash`, and `read_records()` verifies
the full chain. Signed audit checkpoints add an Ed25519 statement over a
domain-separated canonical body containing the log label, entry count and
chain head. The broker verifies a pinned checkpoint signature and requires
the current verified log to contain that exact chain prefix before binding
any socket. This detects whole-tail truncation and rollback when a newer
signed checkpoint exists. The raw chain is still unkeyed; the checkpoint
file must be retained outside the affected host, and automatic remote
retention, reconciliation and device-bound checkpoint signing remain open.

### Launcher and kernel controls

[workspace_isolation.py](../../workspace_isolation.py) and
[workspace_session.py](../../workspace_session.py) create an operator-owned
`0711` state root with `0700` private state, a client-owned `0700` workspace
and temporary directory, and launch the requested command through an
allowlisted environment. It drops to a distinct client UID/GID when the
launcher has root/CAP_SETUID or is inside a user namespace, sets
`no_new_privs`, a parent-death signal and `prlimit` values (64 file
descriptors, 64 processes, 16 MiB file size, no core dumps). Bubblewrap
mode adds user, IPC, PID and UTS namespaces, a read-only runtime view and a
read-write workspace bind; isolated networking is optional and requires
bubblewrap.

[workspace_seccomp.py](../../workspace_seccomp.py) installs a classic-BPF
filter by default on x86_64 and aarch64. It rejects foreign ABIs and x32
aliases, denies ptrace/process-memory access, mount and mount-API syscalls,
module/kexec/reboot, key/BPF/perf/userfaultfd and handle APIs, io_uring, and
namespace creation. Ordinary process/thread creation remains allowed;
`clone` filters every `CLONE_NEW*` bit and `clone3` returns `ENOSYS` for a
safe libc fallback. Bubblewrap composes Landlock and seccomp through an
inner `setpriv` after namespaces are established. `--no-seccomp` is an
explicit lab diagnostic switch, never a silent downgrade.

The unit suite observes real seccomp, bubblewrap and Landlock enforcement;
the QEMU smoke exercises distinct-UID setpriv execution, inherited token
binding, seccomp denial, challenge-origin verification, audit chaining and
replay rejection. The remaining production gaps are concrete: no WSL/Wine
facade, no hardware-bound key, no trusted operator display, no independent
management-plane recovery, and no automated external retention/reconciliation
policy for signed audit checkpoints. Routine lab tasks do not require a
USB device or keyboard mash; those are optional admission rituals, not
identity factors. Do not put real credentials or host data in these
synthetic fixtures.
