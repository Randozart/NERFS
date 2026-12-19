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

### Signed session grants

[workspace_origin.py](../../workspace_origin.py) signs a canonical grant with
OpenSSL Ed25519. The signed fields bind the workspace, operation scope,
prefix mode, use budget, client UID, session ID, 32-byte session nonce,
boot-clock issuance/deadline and the SHA-256 Ed25519 public-key ID. The broker
verifies signature, key ID, nonce, UID and strict liveness before binding
sockets or issuing the Briev scope. [briev/origin.bv](../../briev/origin.bv)
owns field bounds, fixed-width lowercase-hex checks and the deadline/issued
span. The grant format cannot be widened by client JSON, and a valid grant
from an earlier session is rejected by the new session nonce. Changing one
semantic field or one signature nibble fails verification.

This implements origin evidence for a launcher that owns a signing key. A
private key file with mode `0600` is still software key material: compromising
the operator account or key file makes the signature forgeable, and a key
alone proves neither human presence nor enrollment of a particular laptop.
Ephemeral keys generated by a disposable `nerfs-session` are explicitly
lab-only. Hardware-backed identity, a TPM-backed device role and a trusted
display outside the untrusted WSL/shell remain required before depending on
this for production incident access.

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
bubblewrap. Landlock mode is implemented via setpriv filesystem allowlists
in setpriv mode, and the failure of combining it with bubblewrap is
explicit. The unit suite observes real bubblewrap hiding host files and real
Landlock denial; the QEMU smoke exercises distinct-UID setpriv execution,
scrubbed environment, rlimits, signed-origin startup, audit metadata and
cleanup.

The remaining production gaps are concrete: no WSL/Wine facade, no seccomp
filter for the workspace child, no hardware-bound key, no trusted operator
display, no independent management-plane recovery, and no policy for
retaining audit records outside the affected host. Routine lab tasks do not
require a USB device or keyboard mash; those are optional admission rituals,
not identity factors. Do not put real credentials or host data in these
synthetic fixtures.
