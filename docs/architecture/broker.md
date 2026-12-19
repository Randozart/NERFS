# Synthetic workspace broker

The Linux lab broker runs as the operator account and accepts requests
from one distinct client UID. It obtains the connection UID from
`SO_PEERCRED`. The client and operator use separate Unix sockets.
The broker alone opens the SQLite database. The lab deployment assumes
the operator controls the parent directory and runs the client under a
dedicated UID. All processes under that UID can reach the client socket.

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

This milestone exercises local UID separation for one synthetic
record. The remaining production boundaries include launcher-assigned
workspace origin, device-bound identity, independent recovery and an
operator surface outside the untrusted guest.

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
