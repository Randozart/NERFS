# Production access during an incident

**Design proposal · 19 December 2026**  
The Python lab has no production access. This document describes the system to build and exercise before relying on it during an outage.

At 03:17 the on-call engineer needs to know which service is failing, whether they can repair it and whether the repair worked. They may have only their enrolled laptop. **No external USB device, puzzle or keyboard mash should be required for routine access or recovery.**

## Choose the access path

| Situation | Entry and required dependencies | Permitted work |
| --- | --- | --- |
| Normal | WSL on a trusted enrolled device, reachable broker, identity service and trusted display | Inspect a named target, then request specific changes |
| Identity service unavailable | WSL, reachable healthy broker, enrolled device and current locally verifiable emergency policy | Preapproved incident tasks for eligible responders only |
| Broker, WSL or isolation infrastructure unavailable or suspect | Separately secured management console, independent credentials and a trusted endpoint | Repair the failed access infrastructure and restore normal controls |
| Primary laptop lost or compromised | Second enrolled endpoint for normal access, or independent recovery console if enrollment must be repaired | Revoke the lost device and sessions, recover enrollment and verify closure |

WSL remains the only entrance to ordinary protected workspaces, including degraded operation. **Console recovery is an explicit exception** with its own authentication, policy and audit. It must not mint a normal grant on behalf of an unavailable broker. A failed login never automatically selects a weaker path.

### A normal incident

1. **Inspect.** From WSL, request `borrow lantern atlas`. Confirm the environment, host, permitted data and deadline on the trusted surface. Wait for an active workspace. Read the relevant service status, logs and metrics there.
2. **Intervene.** Request `take key chronicle` for one restart on the confirmed host. Verify the fully qualified target and operation again. A new workspace must show its own session identity. A prior lantern grants no restart authority.
3. **Verify.** Check the operation receipt and fresh service health in the trusted workspace. If contact breaks mid-operation, show **outcome unknown** until reconciled with the target. Avoid an automatic retry that could repeat a completed operation.
4. **Close.** Revoke on the trusted surface and verify closure. Confirm that a subsequent protected read is denied. Record the outcome and any exceptional access in the incident record.

These are proposed interactions. The first adapter trial remains read-only. A one-shot action requires an enforceable use count and an independently verifiable outcome before it can be enabled.

## The laptop as Totem

The Totem is a role. On a managed laptop, a platform authenticator can verify the user with a device PIN or biometric. Require a verified device-bound credential when policy depends on enrollment of that specific machine. A synced passkey alone cannot establish that property. A TPM can protect key material on supported systems. It cannot certify what appeared on the screen.

The broker's confirmation surface must be isolated from the untrusted WSL client and facade. Show the principal, workspace identifier, environment, exact resource, operations, remaining uses and expiry in plain language. Provide an accessible confirmation method. Never collect a device PIN inside Absinthe.

This design trusts the endpoint OS and its secure display path. If either is suspect, stop using that endpoint. A separate device with a trusted display can independently confirm scope. A touch-only key cannot show the target, and even an independent display cannot make a compromised workspace safe for viewing secrets. Use a known-good endpoint for recovery.

## Keep protected work predictable

Within a protected workspace, paths stay stable, errors describe actual failures, and scripts see consistent semantics. Restrict the non-Euclidean graph and simulated success to the untrusted presentation. A protected write must never fall through to a mirror.

| Proposed request | Maximum intended scope | Starting lease for trials |
| --- | --- | --- |
| `borrow lantern` | Selected status, redacted logs and metrics | 30 minutes |
| `take key` | Named service operation with an explicit use limit | 15 minutes |
| `open workshop` | Approved deployment actions on one target | 15 minutes |
| `pick mushroom` | Disposable synthetic workspace with no production grant | Until session closes |
| `wear crown` | Exceptional, enumerated elevated operations | 5 minutes |
| `return key` or `wake up` | Withdraw current authority or end the workspace | Immediate withdrawal request |

The adapter must constrain effects even when a tool can spawn a child, open another file or invoke an editor. The broker checks every protected operation. Routine work within scope requires no further ceremony. Warn before expiry, offer an explicit renewal and recheck policy. The previous deadline stands if renewal fails. Expiry stops new protected operations even during an incident.

The fairy may explain a mismatch in plain language on the trusted side. Its mirror counterpart knows only fictional data. Reserve the [Bridge of Death](bridge.md) for consequential decisions such as choosing a restore point. Skip it for routine inspection and recovery.

## Degraded operation and recovery

### When the identity provider is down

Before an outage, establish a narrowly scoped, time-limited emergency policy and enrolled public credentials the broker can verify locally. During the outage require explicit emergency activation and fresh local user verification. Show the degraded state and log each activation. A stale policy may miss a revocation. Set a maximum offline age before testing, deny access beyond it and use independent recovery if necessary.

This path still needs a reachable broker, trusted time and a route to the target. A total network outage requires a separately reachable management plane or local console. If none is available, record the outage as unrecoverable through remote access.

### When the control plane itself is broken

Prepare separately protected recovery credentials and a management endpoint that can operate without production DNS, the identity provider, WSL, NERFS or the broker. Keep recovery material outside the protected filesystem. Test this independence by removing each dependency in a disposable environment. If the management plane shares a failed dependency, the recovery design has failed.

Authenticate the responder, record the reason, limit access to the repair and alert on activation. Preserve audit evidence outside the affected host. Plan for loss of the central collector with a protected independent record and later reconciliation. Afterward revoke emergency authority, replace any exposed credentials, verify normal login and review what changed. Credential custody, offline validity and audit failure policy require explicit decisions before deployment.

## Build order

| Priority | Deliverable | Release condition |
| --- | --- | --- |
| P0 | Default-deny broker, device-bound identity, isolated untrusted workloads, independent audit and recovery | An unauthorized client cannot read a protected marker. A responder can repair a failed broker without it. |
| P1 | Scoped leases, revocation, protected system files, network separation, secret isolation and resource budgets | Old handles lose access and a busy mirror cannot starve the protected workspace. |
| P2 | Synthetic environments, canary events and optional rituals | Evaluate detection and operator mistakes against a direct approval baseline. Keep production credentials and data out of decoys. |

See the [incident exercises](evaluation.md#incident-exercises) for proposed thresholds and the [security contracts](security.md) for grant semantics.


## Lab progress against this proposal (20 December 2026)

The current lab has the beginning of the access path, not the emergency
path. `nerfs-session` receives a broker-issued challenge, signs it with an
enrolled Ed25519 key, binds every broker connection to a per-session
capability and launches a separate UID workspace with seccomp enabled by
default. The broker rechecks the live Briev read decision for every read and
held FUSE handle; the audit log is SHA-256 chained and pinned by a signed
checkpoint verified before sockets bind. No external USB or keyboard mash is
required for routine lab work. The VM smoke checks the challenge/grant,
token binding, seccomp denial, signed checkpoint prefix, cleanup, distinct-UID
execution and resource limits. This keeps ordinary work
predictable and does not obstruct operations with a puzzle.

Still required before relying on it during a production incident:

- a host-enforced WSL-only entrance and a Windows/Wine facade that receives
  no protected handles;
- a device-bound identity (or an explicitly chosen emergency policy) and a
  trusted operator display that shows the actual broker target and expiry;
- an independent management console that can repair a failed broker, WSL or
  isolation layer without asking the failed system for a grant;
- externally retained signed audit checkpoints, retention and reconciliation
  outside the affected host (the local chain and checkpoint file are software
  artifacts);
- a deliberate policy for real secrets, emergency activation and post-incident
  revocation.

No component here should be used with production credentials or real
protected data yet.
