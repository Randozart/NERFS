# NERFS and Absinthe architecture

The filesystem core contract describes configurable graph navigation,
synthetic views, writable native trees, and filesystem reactions. This
overview covers the Absinthe lab and its security integrations.
[Filesystem core contract](filesystem.md)

**Status · 20 December 2026** · The Python lab, Briev trace, leased Linux graphs, scoped broker, multi-node synthetic store and signed launcher sessions exist. The systems design below is a proposal for a disposable VM. No component currently protects real host data.

The central question is whether an administrator can reliably tell which resources they control while someone observing the shell cannot tell from the ritual alone. Two requirements pull in opposite directions. A convincing mirror hides mistakes. A good administration tool helps people notice them before they act. The proposed design gives the operator a separate way to verify the target.

- [Production incident access](incident-access.md) defines normal, degraded and recovery paths, including the management-console exception.
- [Rituals and the Totem](rituals.md) maps public commands to proposed capabilities and trusted confirmation.
- [The Bridge of Death](bridge.md) explores three questions as an alternative to the chess walk.
- [Threat model and authorization contracts](security.md) defines who can ask for access, who can grant it and when it ends.
- [Evaluation plan](evaluation.md) separates tested behavior from open experiments.
- [Lab walkthrough](../../README.md) runs the current implementation.

## What runs today

The [Linux adapter](../../fuse/README.md) embeds the public ledger and recipe
from two checked Briev traces. The cellar and mirror share visible paths and
carry distinct fixture IDs. In leased mode, the adapter links four compiled
Briev policy functions and tracks one lease per mount. Absinthe can select and supervise the mount after passage. Standalone CLI
options also select either graph for testing.

[briev/workspace.bv](../../briev/workspace.bv) compiles to a shared policy
library for the synthetic workspace. Briev owns the broker's one-proposal
lifecycle, approval binding, 60-second pending and commit timers, connection
withdrawal and one-shot commit state. It also owns record-request validation,
generation increments and replay/conflict decisions. Python supplies the
host facts: kernel-authenticated Unix peer tokens, liveness observations,
CLOCK_BOOTTIME readings, JSON adaptation and SQLite transactions. The
numeric boundary contracts are verified; string scans and stateful C ABI
exports are exercised through the compiled-library and VM tests.

Five companion Briev policy modules are now built alongside it:
[briev/scope.bv](../../briev/scope.bv) owns the launcher-assigned workspace
and operation scope, use budget and strict deadline;
[briev/nodes.bv](../../briev/nodes.bv) owns multi-node name/payload rules,
canonical request keys, replay decisions and generation transitions;
[briev/audit.bv](../../briev/audit.bv) owns the audit vocabulary and strict
UTF-8 field validation; [briev/origin.bv](../../briev/origin.bv) owns
signed-origin field bounds, fixed-width hex and strict deadline/liveness
checks; and [briev/access.bv](../../briev/access.bv) owns the live protected-read
decision for record snapshots and node list/read. The Python hosts continue
to own Unix sockets, SQLite transactions, OpenSSL Ed25519 operations, clocks,
session capability binding and the FUSE interface.

[workspace_broker.py](../../workspace_broker.py) now routes multi-node
proposals and commits through the same one-shot approval state machine, and
`nerfs-nodes-mount` presents the brokered node namespace as a flat directory
of files. [workspace_origin.py](../../workspace_origin.py) signs and verifies
launcher origin grants with OpenSSL Ed25519;
[workspace_trust.py](../../workspace_trust.py) owns enrolled key rotation,
revocation and broker challenges; [workspace_access.py](../../workspace_access.py)
binds protected reads to the compiled Briev decision; [workspace_audit.py](../../workspace_audit.py)
chains records and verifies signed rollback checkpoints, exposed through
`nerfs-audit`; [workspace_trust_cli.py](../../workspace_trust_cli.py) exposes
enrollment, revocation and verification as `nerfs-trust`;
[workspace_session_binding.py](../../workspace_session_binding.py) passes a
per-session bearer capability through an inherited memfd; and
[workspace_seccomp.py](../../workspace_seccomp.py) generates classic-BPF
filters. [workspace_isolation.py](../../workspace_isolation.py) and
[workspace_session.py](../../workspace_session.py) compose scrubbed
environments, resource limits, distinct-UID execution, seccomp, namespaces
and Landlock. None of these is a production identity or WSL/Wine boundary;
see [security.md](security.md).

### Filesystem milestones

| Milestone | Acceptance |
| --- | --- |
| Installable graphs | Stage and mount either graph. Verify ordinary reads, graph-specific fixture checks, expiry and withdrawal. |
| Interactive handoff | Bind the selected public graph to one interactive session. Unmount on session termination and test both routes end to end. |
| [VM deployment smoke](../../vm/README.md) | Boot a disposable guest with both staged graphs and verify withdrawal without guest networking or host shares. |
| [Local workspace broker](broker.md) | Verify distinct Linux peer identities, one-shot approval, expiry, disconnect and durable receipts. |
| Isolated lab workspace | Exercise launcher, origin binding and scoped authorization in a disposable Linux VM with synthetic fixtures. Verify the trusted operator path and independent recovery. |
| [Persistent storage](writes.md) | Verify a fixed synthetic record replacement through commit, cancellation and lost-reply recovery. |
| Scoped broker authorization | Verify launcher-assigned workspace/operation scope, use exhaustion, expiry, audit records and fail-closed operator inspection in a separate-UID run and disposable VM. |
| Multi-node synthetic store | Verify create, replace, append, truncate, rename and delete with per-node generations, durable receipts, `nerfs-nodes`, broker approval and `nerfs-nodes-mount`. |
| Signed launcher origin | Verify challenge-bound Ed25519 grants against an enrolled trust store, one-time challenge consumption, audit hash chaining and replay rejection in inspection, tests and the VM. |
| Protected reads and session binding | Recheck live Briev read authority at brokerage and on held FUSE handles; bind each client connection to an inherited session capability and fail closed on expiry, revocation, rename or unlink. |
| Isolated lab launcher | Verify scrubbed environment, distinct UID/GID, no_new_privs, rlimits, default seccomp and composable bubblewrap/Landlock in disposable tests; no claim of WSL, hardware identity, trusted display or independent recovery. |

One Python process reads lines, updates a session and prints strings. The labels L0, L1 and L2 describe rooms in that process. The only separation between rooms is the program's control flow.

```text
L0  Mirage  ── wsl ──▶  L1  WSL home  ── cd glade ──▶  glade
       ▲                     │                            │
       └──── cd /mnt/c ──────┘                     absh reveals .fairy
                                                          │
                                            greet fairy → take key
                                                          │
                                          mash → optional simulated ok
                                                          │
                                           moves → open → pass door
                                               ┌──────────┴──────────┐
                                        exact sequence           diverted
                                               ▼                     ▼
                                       L2 cellar ⇄ still     L0 mirror ⇄ still
                                        /cellar                 /cellar
```

| Owner | State and responsibility |
| --- | --- |
| [Absinthe](../../absinthe.py) | `Session.step` checks expiry before dispatch. `challenge` handles the key. `play` selects a destination on passage. `navigate` resolves literal commands. |
| [Green Fairy](../../fairy.py) | `begin` turns the configured piece and compass into an ordered sequence. `Journey.advance` records progress and remembers any out-of-order ritual action. |
| [NERFS](../../nerfs.py) | `Room` identifies a node. `Room.path` supplies its display name. `FILES` and `DOORS` define the contents and directed edges. |

### What the door decides

1. Only `absh` in the glade starts a journey. Looking at files leaves the sequence alone. Leaving the glade discards it.
2. On `take key`, a random gate accepts either a nonempty mash alone or a mash followed by the literal event `ok`. Extra mashes while waiting for `ok` are free. Cancellation clears the journey. An unexpected gate response returns to the Mirage.
3. Taking the key advances the sequence. It grants no lease. A wrong ritual move sets a persistent diversion flag. A later correct suffix cannot clear it.
4. During a journey, `pass door` consumes the journey. Only a complete, undiverted sequence selects the cellar. Every other passage selects the **same mirror graph**. Seven wrong knight routes share that graph.
5. Both destinations start a 60-second lease. On the first command at or after the deadline the simulator resets, then processes the command in the Mirage. There is no background revocation.

Two walks through `still` return to the starting room. Each graph has its own files and edges. A path such as `/cellar` therefore cannot identify a resource uniquely. A future adapter must preserve the identity of the graph and node even when display names coincide.

## Proposed systems boundary

**WSL is the sole entry for normal protected sessions.** The Windows facade can request a fresh WSL session. It receives no handle to that session's protected resources. Here WSL means a proposed native Linux environment presented as WSL. Actual Microsoft WSL interoperability is outside this design.

```text
Untrusted presentation                         Trusted host
┌──────────────────────────┐                   ┌─────────────────────────┐
│ L0 Windows facade        │── launch request ▶│ Session launcher        │
│ Synthetic files only     │                   │ Creates isolated L1     │
└──────────────────────────┘                   └────────────┬────────────┘
                                               binds session│
┌──────────────────────────┐                   ┌────────────▼────────────┐
│ L1 WSL + Absinthe        │── request only ──▶│ Authorization broker    │
│ Fairy and mirror views   │                   │ Identity, scope, expiry │
└──────────────────────────┘                   └──────┬───────────┬──────┘
                                                     │           │
                                      trusted operator UI        │
                                      confirms target            ▼
                                                  isolated L2 workspace
                                                  scoped resource adapter
```

The proposed launcher establishes the caller's session identity outside the parser. The broker accepts requests only from eligible WSL sessions. A direct task selection or an optional puzzle can trigger a request. The broker independently requires an authenticated principal, policy approval and confirmation of the target on a trusted surface. A typed `ok` has no meaning there.

A grant opens a fresh protected workspace with its own trusted input and output. The original shell never receives a reusable grant, real file contents or control of that workspace. This handoff is a deliberate design choice. Returning protected output to a compromised terminal would give its observer the same access as the operator. Continuity of the user experience across that handoff remains an experiment.

### Implementation choices still open

| Candidate | Intended responsibility | Question before adoption |
| --- | --- | --- |
| NixOS VM and Wine | Reproducible, disposable host and optional Windows facade | Can the facade run without shared host credentials, mounts or privileged services? |
| Linux namespaces, Landlock and seccomp | Limit process visibility, filesystem access and system calls | Which restrictions are enforced for every child on the selected kernel? |
| Read-only FUSE adapter | Expose a selected graph to ordinary tools | Can cached reads and live handles satisfy the revocation contract? |
| Briev | Specify transition preconditions and postconditions | Can the implementation and model agree on every trace in the test corpus? |
| Hardware-backed identity and independent display | Authenticate the operator and show the actual grant | Can the operator verify the target even when the shell lies? |

These are candidate responsibilities. The [first Briev trace](../../briev/README.md) models all four chess walks. VM, kernel policy and hardware protocol choices remain open.

## Decision history

The [initial lab](../plans/2026-12-19-122209-absinthe.md) introduced WSL entry and leases. The [fairy change](../plans/2026-12-19-123755-green-fairy.md) moved the mash to key pickup and the lease to passage. The [architecture plan](../plans/2026-12-19-125831-architecture.md) records the rationale for separating those lab events from future authorization. The [multi-node signed isolation plan](../plans/2026-12-19-233815-multi-node-signed-isolation.md) records the broker routing, signed origin and launcher-hardening increment. The [session-read-origin-isolation plan](../plans/2026-12-20-084059-session-read-origin-isolation.md) records protected-read revalidation, challenge-bound trust enrollment, audit chaining and seccomp/Landlock composition.
