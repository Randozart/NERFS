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
durable audit records and a Briev-owned authorization/record-policy core for
one synthetic record. The remaining production boundaries include binding
that scope to an isolated OS session with cryptographic origin evidence,
device-bound identity, independent recovery and an operator surface outside
the untrusted guest.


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
