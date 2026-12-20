# Synthetic workspace broker

The Linux lab broker runs as the operator account and accepts requests
from one distinct client UID. It obtains the connection UID from
`SO_PEERCRED`. The client and operator use separate Unix sockets.
The broker alone opens the SQLite database. The lab deployment assumes
the operator controls the parent directory and runs the client under a
dedicated UID. All processes under that UID can reach the client socket.

The authorization state machine is compiled Briev in
[briev/workspace.bv](../../briev/workspace.bv), loaded as
`libnerfs-workspace.so`. Briev owns the empty/pending/approved/committing
phases, request numbering, exact request and payload retention, the 60-second
pending and approval deadlines, owner/approver binding and one-shot commit
consumption. Python only assigns positive connection tokens, reads
CLOCK_BOOTTIME, reports whether bound sockets remain open and adapts the JSON
protocol. `make test` builds and exercises the shared policy through its C
ABI, including boundary expiry, wrong-peer, revocation, disconnect and replay
cases.

Create a new mode 0711 state directory under an operator-controlled,
traversable parent. Start the server and then open the operator console
as the same account. For example, with a dedicated lab client UID of
100001 and an existing state directory, run these in separate terminals.

```sh
nerfs-broker /path/to/state --client-uid 100001
nerfs-broker /path/to/state --operator
```

Run the installed client as the configured client UID. It submits a
bounded file and waits for the operator to inspect and approve the
request. Enter `commit` at the client prompt after approval.

```sh
nerfs-client /path/to/state record-1 0 /path/to/synthetic-input
```

The client socket uses Unix `SOCK_SEQPACKET` with one JSON object per
packet. The client must hold the same connection from proposal through
commit. The operator console accepts one JSON object per line.

| Endpoint | Example request |
| --- | --- |
| Client | `{"command":"propose","operation":"record-1","expected":0,"contents":"6162"}` |
| Operator | `{"command":"inspect"}` |
| Operator | `{"command":"approve","request":1}` |
| Client | `{"command":"commit","request":1}` |
| Operator | `{"command":"receipt","operation":"record-1"}` |
| Operator | `{"command":"revoke","request":1}` |

Use the returned request number. Inspection shows the operation ID,
expected generation and exact payload as hex. The operator approval
connection must stay open. Only one proposal can be pending. After
approval, a boot-clock lease permits one commit attempt for the exact
proposal. Disconnect, a processed withdrawal or expiry closes the
request. The broker serializes decisions and commits. A withdrawal
queued during a commit takes effect after the dispatcher handles it.
Check the durable receipt after an interrupted or unavailable reply.

Normal shutdown with Ctrl-C removes the sockets. For recovery from an
unclean exit, the operator must confirm the old broker is gone before
removing leftover socket files. The private database remains in place.
Restart begins with no approvals.

This milestone exercises local UID separation, launcher-assigned scope,
durable audit records and a Briev-owned authorization/record-policy core.
The follow-up lab increment adds a multi-node namespace, OpenSSL Ed25519
signed origin grants and a separate-UID session launcher. These remain lab
mechanisms: binding to a production WSL facade, hardware-backed identity,
independent recovery and an operator surface outside the untrusted guest
are still open.


## Launcher-assigned scope and audit

An operator or launcher can bind the broker to one workspace identity and
operation scope at startup:

```sh
nerfs-broker /path/to/state --client-uid 100001 \
    --workspace ws-1 --allow-operation rec: --scope-prefix \
    --scope-uses 3 --scope-ttl 300 --audit-log /path/to/audit.jsonl
```

[briev/scope.bv](../../briev/scope.bv) enforces the exact operation or exact
prefix, strict deadline and bounded use count. The client protocol carries no
workspace or scope field, so a client cannot assert or widen the launcher's
grant. The scope is one cell for the broker lifetime; restart requires the
launcher to issue a fresh scope. A use is reserved when a commit is armed,
the operation/deadline are rechecked in the transaction admission callback,
and a use is not refunded if SQLite later reports a conflict; this keeps the
grant fail-closed. Operator `inspect` includes the workspace, scope operation,
prefix mode, active flag, remaining uses and scope deadline.

With `--audit-log`, the broker writes canonical JSON Lines through
[workspace_audit.py](../../workspace_audit.py): owner-only mode 0600,
`O_APPEND`, `flock`, per-record `fsync` and explicit incomplete-tail handling.
Records carry timestamps, event, decision, request/workspace/operation
identifiers and a controlled reason vocabulary; payload contents and secret-like
fields are rejected. When auditing is enabled, audit failure rolls back a
proposal or approval; a commit reports an unknown storage outcome because the
record may already be durable; a withdrawal remains effective and also
reports an unavailable outcome. The unscoped mode stays available for the
existing lab smoke tests; the scoped mode is the protected path.

## Repeat the separate-UID test

On Linux with subordinate UID and GID mappings configured for your account,
stage the package and test harness at a path the mapped clients can traverse.

```sh
stage=$(mktemp -d)
chmod 755 "$stage"
make install PREFIX=/usr DESTDIR="$stage"
install -m644 fuse/smoke_broker.py "$stage/smoke_broker.py"
unshare --map-root-user --map-auto python3 -B "$stage/smoke_broker.py" \
    "$stage/usr/bin/nerfs-broker" --expiry
```

The test creates disposable broker state, exercises the server under
three mapped UIDs, and commits through the installed client. With
`--expiry`, it waits 60 seconds for real lease expiry.


## Multi-node broker namespace

The same broker process and approval state machine serve one fixed `/record`
and a flat collection of named synthetic nodes in the same SQLite database.
The node policy remains Briev-owned in [briev/nodes.bv](../../briev/nodes.bv);
[workspace_nodes_rpc.py](../../workspace_nodes_rpc.py) validates strict JSON
fields and projects the canonical request key into a 69-character
`node:<sha256>` binding for the one-shot approval state.

| Endpoint | Command and fields | Result |
| --- | --- | --- |
| Client | `node_list` | `{"nodes":[{"name","generation","length"},...]}` |
| Client | `node_snapshot`, `name` | committed generation and lowercase-hex contents, or `not_found` |
| Client | `node_propose`, `kind`, `operation`, `source`, `expected`, plus kind fields | `{"request": N}` |
| Client | `node_status`, `request` | `{"approved": bool}` |
| Client | `node_commit`, `request` | `{"generation": int}` |
| Operator | `node_receipt`, `operation` | `{"generation": int or null}` |

Kinds are `create`, `replace`, `append`, `truncate`, `rename` and `delete`.
`operation` is 1–128 Unicode code points and is the idempotency key, so the
launcher scope matches the logical operation ID (exact or prefix). The
workspace policy separately binds the SHA-256 of the Briev canonical key and
the exact payload, then keeps them Briev-owned through approval and commit.
Only one request—record or node—can be pending at once. The operator
inspection view shows kind, source, target, expected generation, truncate
length and payload hex without placing payload bytes in the audit log.
Storage opens a `BEGIN IMMEDIATE` transaction, checks the armed lease and
scope liveness before decision and again before returning, and rolls back
both data and receipt when either check fails. A stale expected generation
is a conflict and consumes a reserved scope use fail-closed. Diagnostics and
receipt recovery stay on the operator endpoint.

The installed `nerfs-nodes` console remains available for local
single-process inspection. `nerfs-nodes-mount CLIENT_SOCKET MOUNTPOINT`
exposes the same broker namespace through FUSE; it is a separate mount, so
the fixed `/record` incompatible change is preserved. See
[writes.md](writes.md#mounted-node-namespace).

## Enrolled challenge-bound origin grants

[workspace_trust.py](../../workspace_trust.py) stores enrolled Ed25519
launcher keys in an owner-only canonical JSON trust store with `active` and
`revoked` status, including explicit rotation and revocation operations. In
the production-boundary lab path the broker generates a fresh challenge
(session ID, 32-byte nonce, client UID and boot-clock window), persists it
owner-only, and waits for a signed grant. [workspace_session.py](../../workspace_session.py)
signs that exact challenge with an enrolled key. The broker verifies the
challenge and grant, consumes the challenge once, and only then binds its
sockets or derives the Briev scope:

```sh
nerfs-broker STATE --client-uid UID \
    --trust-store TRUST.json --session-id SESSION \
    --challenge-path CHALLENGE.json --origin-grant GRANT.json \
    --session-token-file TOKEN --audit-log AUDIT.jsonl \
    --audit-checkpoint CHECKPOINT.json
```

`--session-token-file` is mandatory in trust-store mode, and a trust-store
session that enables `--audit-log` must also supply `--audit-checkpoint` or
an existing non-empty log cannot be accepted. The direct
`--origin-grant`/`--origin-public-key`/`--session-nonce` bundle remains an
explicit lab fallback and is rejected when mixed with trust-store flags.

[workspace_origin.py](../../workspace_origin.py) implements Ed25519 signing
and verification through the local OpenSSL executable, with no Python crypto
dependency. The canonical grant signature covers `version`, `workspace`,
`operation`, `prefix`, `uses`, `client_uid`, `session_id`, `session_nonce`,
`issued_ns`, `deadline_ns` and `launcher_id`. `launcher_id` is the SHA-256 of
the 44-byte Ed25519 SubjectPublicKeyInfo, so a grant cannot claim a different
signer identity than its key. [briev/origin.bv](../../briev/origin.bv)
checks numeric bounds, UTF-8/hex shape, strict liveness and exact
issued-to-deadline arithmetic. Legacy scope flags are rejected in signed
mode; verification happens before sockets are bound. A software key
establishes possession of key material, not human presence or a specific
hardware device.

## Protected read checks and per-connection capability

[briev/access.bv](../../briev/access.bv) owns the read decision for
`(record, snapshot)`, `(node, list)` and `(node, read)`. The broker rechecks
the live scope, Briev clock and resource/operation pair when serving each
read, so expiry or revocation denies later operations even after startup.
The `read_check` client command returns only `allowed` or `not_found` and
never released contents. Unscoped legacy lab brokers retain read behavior;
scoped brokers are default-deny.

[workspace_session_binding.py](../../workspace_session_binding.py) creates
one random 32-byte session token. `nerfs-session` writes it to an owner-only
`0600` file for broker startup and passes a sealed memfd to the child through
the inherited `NERFS_SESSION_TOKEN_FD` descriptor. The broker consumes only
`{"command":"bind","token":"..."}` before any other client command, compares
the token in constant time and records binding per Unix connection. The token
value is excluded from logs, audit records and environment values.

[workspace_audit.py](../../workspace_audit.py) writes SHA-256 `previous_hash`
and `record_hash` fields and verifies the chain on read. Ordinary field
edits, reordering, insertion and middle deletion fail closed. Signed audit
checkpoints add a domain-separated Ed25519 statement binding the log label,
entry count and chain head. The broker verifies a pinned checkpoint and its
prefix inside the current log before binding sockets; a shorter or rewritten
log fails closed. `nerfs-session` updates the checkpoint after a clean broker
shutdown, while `nerfs-audit init`, `checkpoint`, `verify` and `verify-chain`
support manual operation. The raw chain remains unkeyed and a checkpoint file
must still be retained outside the affected host; automatic remote retention
and reconciliation are open.

## Hardened lab session launcher

`nerfs-session` prepares a disposable per-session state tree, waits for the
broker challenge, signs the grant with the enrolled key, starts the broker
and launches an explicit command as a distinct client UID. The fixed state
root must be operator-owned mode `0711`; private signing state is `0700`; the
client workspace and `.tmp` are owned by the client UID with mode `0700`.
Without `--trust-store` the launcher uses the explicit ephemeral/direct lab
fallback; production identity must supply an enrolled key or a hardware-backed
authenticator. It forwards terminal signals, waits for both sockets with
ownership checks, stops the broker with bounded escalation and removes only
disposable state.

[workspace_isolation.py](../../workspace_isolation.py) composes `prlimit`
limits (64 files, 64 processes, 16 MiB file size, no core dumps), `setpriv`
UID/GID drop with cleared groups, `no_new_privs` and parent-death SIGKILL,
then an environment allowlist. Bubblewrap mode unshares user, IPC, PID and
UTS namespaces, mounts a read-only runtime view, binds the workspace
read-write at `/workspace`, exposes broker state and the seccomp filter
read-only, and optionally isolates networking. Landlock can now be applied
inside bubblewrap through an inner `setpriv` after namespace setup; setpriv
mode applies it directly.

[workspace_seccomp.py](../../workspace_seccomp.py) generates a classic-BPF
filter enabled by default for `nerfs-session`. It rejects foreign ABIs and
x32 aliases, denies ptrace/process-memory, mount APIs, module/kexec/reboot,
key/BPF/perf/userfaultfd, handle APIs, io_uring and namespace creation while
allowing ordinary process/thread creation and returning `ENOSYS` from
`clone3` for libc fallback. `--no-seccomp` is an explicit diagnostic opt-out.
The unit suite observes real seccomp, bubblewrap and Landlock enforcement; the
VM smoke exercises distinct-UID execution, inherited token binding, seccomp
denial, challenge origin, audit chaining and replay rejection. WSL/Wine
facade isolation, hardware-bound identity, a trusted display and independent
recovery remain outside this lab layer.
