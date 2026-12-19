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

## Signed launcher origin grants

[workspace_origin.py](../../workspace_origin.py) implements Ed25519
signing and verification through the local OpenSSL executable, with no
Python crypto dependency. The grant is canonical compact ASCII JSON whose
signature covers `version`, `workspace`, `operation`, `prefix`, `uses`,
`client_uid`, `session_id`, `session_nonce`, `issued_ns`, `deadline_ns` and
`launcher_id`. `launcher_id` is the SHA-256 of the 44-byte Ed25519
SubjectPublicKeyInfo, so a grant cannot claim a different signer identity
than its key. [briev/origin.bv](../../briev/origin.bv) checks numeric bounds,
UTF-8/hex shape, strict liveness and the exact issued-to-deadline addition.
The broker requires the complete signed bundle at startup:

```sh
nerfs-broker STATE --client-uid UID \
    --origin-grant GRANT.json --origin-public-key PUBLIC.pem \
    --session-nonce NONCE --audit-log AUDIT.jsonl
```

The broker verifies the signature, launcher key ID, boot-clock window,
expected session nonce and client UID, then derives the exact scope and
deadline from the grant; legacy scope flags are rejected in signed mode.
The grant file is validated as a bounded owner-only JSON file and must not
be a symlink. Verification happens before the state directory sockets are
bound. The legacy `--workspace`/`--allow-operation` flags remain for old lab
smokes and are not a signed-origin path yet. A software key establishes
access to key material, not a human presence or a specific hardware device.
The session nonce blocks replay of a grant into another broker session;
the signature alone does not make an operator device trustworthy.

## Hardened lab session launcher

`nerfs-session` prepares a disposable per-session state tree, signs a live
origin grant, starts the broker with that signed bundle and launches an
explicit command as a distinct client UID. The fixed state root must be
operator-owned mode `0711`; private signing state is `0700`; the client
workspace and `.tmp` are owned by the client UID with mode `0700`. Without
`--signing-key` the launcher generates an ephemeral keypair and labels it as
such; production identity must supply an enrolled key or a hardware-backed
authenticator. It forwards terminal signals, waits for both sockets with
ownership checks, stops the broker with bounded escalation and removes only
disposable state.

[workspace_isolation.py](../../workspace_isolation.py) composes `prlimit`
limits (64 files, 64 processes, 16 MiB file size, no core dumps), `setpriv`
UID/GID drop with cleared groups, `no_new_privs` and parent-death SIGKILL,
then an environment allowlist. Optional bubblewrap mode unshares user, IPC,
PID and UTS namespaces, mounts a read-only runtime view, binds the workspace
read-write at `/workspace`, and exposes the broker state directory read-only.
With `--network isolated` it also unshares the network namespace; the default
`shared` mode uses `--share-net` for lab usability. Optional Landlock is
implemented through util-linux `setpriv` filesystem rules in `setpriv` mode;
combining it with bubblewrap fails explicitly because Landlock would block
bubblewrap's user-namespace setup. Seccomp, WSL facade isolation, a Wine
boundary, device-bound identity and an independent display are not part of
this lab layer. Kernel observations in the unit tests cover bubblewrap
hiding host home and scrubbing `LD_PRELOAD`, and Landlock permitting the
workspace while denying a sibling path.
