# Persistent workspace writes

The first persistent operation replaces one fixed synthetic record. The
cellar and mirror mounts continue to serve their immutable fixtures. The [local lab broker](broker.md) checks the caller, fixed operation and
lease before admitting record replacements. The storage interface accepts
bytes, an operation ID and an expected generation. There is no pathname
in the request.

[briev/workspace.bv](../../briev/workspace.bv) owns request validation, the
4 KiB payload and 1-128 codepoint operation limits, the deterministic next
generation and the apply/replay/conflict decision. Python reads the current
record and receipt inside `BEGIN IMMEDIATE`, passes those raw facts to Briev,
and performs only the SQLite update or rollback selected by the Briev result.
The same policy library supplies the lease deadline and liveness predicate to
the local console.

## Transaction

Store the record, its generation and completed operation receipts in the
same SQLite database. Serialize writers with a write transaction. Compare
the expected generation inside that transaction. Reserve operation IDs
for the lifetime of the database. A retry of an identical successful
request returns its existing receipt without another write. The same ID
with a different generation or payload fails.

The broker must check the lease after obtaining the write transaction
and immediately before submission to commit. A lease that ends before
this check cancels the transaction. An admitted commit may finish after
expiry. Changes become durable at successful SQLite commit with
synchronous FULL on local storage. An error or lost reply during commit
leaves the outcome unknown until the trusted operator checks the receipt.
The receipt query needs its own read permission. It returns the operation
ID and committed generation without writing again.

| Event | Required outcome |
| --- | --- |
| Wrong generation | Report conflict and preserve the record. |
| Lease ends before commit admission | Roll back, including the pending receipt. |
| Process stops before commit | Recovery returns the old record and no receipt. |
| Commit succeeds and reply is lost | The operation ID resolves to the new generation. |
| A later writer has already committed | An older receipt remains queryable. |
| Same ID and different contents | Reject the request and preserve both record and original receipt. |

This narrow contract supports testing loss and retry before exposing a
general-purpose write interface. POSIX partial writes, rename, mmap
writes and host-backed resources each require their own contracts.

## Local lab console

The installed `nerfs-workspace` command operates on a database in a
directory controlled by the local operator.

```sh
work=$(mktemp -d)
printf 'synthetic record\n' > "$work/input"
nerfs-workspace "$work/workspace.sqlite" init
nerfs-workspace "$work/workspace.sqlite" replace example 0 "$work/input"
nerfs-workspace "$work/workspace.sqlite" receipt example
```

Replacement requires approval on the controlling terminal and starts a
60-second boot-clock lease. Local filesystem permissions govern
database and receipt access. The console uses the local account's
authority. The broker design still requires a trusted operator surface,
launcher-assigned origin and isolation from the untrusted workspace.


## Multi-node synthetic store

The standalone `nerfs-nodes` command extends the lab beyond `/record` to a
small multi-node store. [briev/nodes.bv](../../briev/nodes.bv) owns node-name
and payload validation, canonical request-key construction, exact replay
detection and generation-transition decisions. Python's
[workspace_nodes.py](../../workspace_nodes.py) owns only SQLite transactions,
byte concatenation/zero-fill and receipt persistence.

```sh
work=$(mktemp -d)
printf 'alpha' > "$work/input"
nerfs-nodes "$work/nodes.sqlite" init
nerfs-nodes "$work/nodes.sqlite" create create-alpha alpha "$work/input"
nerfs-nodes "$work/nodes.sqlite" replace replace-alpha alpha 1 "$work/input"
nerfs-nodes "$work/nodes.sqlite" append append-alpha alpha 2 "$work/input"
nerfs-nodes "$work/nodes.sqlite" rename rename-alpha alpha 3 beta
nerfs-nodes "$work/nodes.sqlite" list
nerfs-nodes "$work/nodes.sqlite" cat beta
nerfs-nodes "$work/nodes.sqlite" delete delete-beta beta 4
nerfs-nodes "$work/nodes.sqlite" receipt append-alpha
```

| Operation | Expected generation | Result |
| --- | --- | --- |
| `create` | `0`, node absent | generation `1` |
| `replace`, `append`, `truncate` | current node generation | `expected + 1` |
| `rename` | current source generation; destination absent | `expected + 1` |
| `delete` | current node generation | receipt generation `0` |

Node names are 1–64 UTF-8 code points, single-component and free of control
characters, `/`, `\`, `.` and `..`. Node payloads are at most 4096 bytes.
Every operation ID is 1–128 Unicode code points and idempotent: an exact retry
returns its recorded result, while the same ID with a different normalized
request is rejected. Writers use `BEGIN IMMEDIATE` with `PRAGMA synchronous=FULL`;
a stale expected generation is a conflict and leaves all nodes unchanged.

This store is currently a local console/library milestone. The single-record
broker protocol and `nerfs-workspace-mount` still expose only `/record`; a
multi-node broker protocol and multi-file FUSE namespace remain follow-up
integration work.

## Mounted record

The separate writable mount exposes a single file named `record`.
Run it as the broker's configured workspace UID.

```sh
nerfs-workspace-mount /path/to/state/client.sock /path/to/mount
```

From another terminal under the workspace account, run a tool that calls
`fsync`, such as `dd`.

```sh
printf 'new record\n' | dd of=/path/to/mount/record conv=fsync
```

While the writer waits, the operator uses the broker console to inspect and
approve or revoke the exact proposal. A fresh reader sees the last committed
generation until the broker commits. An open handle keeps its snapshot.
Writable handles stage positioned writes and truncation in memory, up to 4096
bytes. A successful `fsync` confirms the durable generation. A dirty close
fails and discards staged data. A stale generation returns ESTALE.

The mount keeps one connection through approval and commit. A transport
failure during commit returns an I/O error and prints the operation ID to
the mount's stderr for receipt lookup. If the receipt exists, use its
generation to confirm the previous write. If the broker has settled and
the receipt is absent, reopen the record, inspect its current contents,
then submit the intended replacement for a new approval. The mount
has one fixed file and supports buffered edits through read and write
syscalls. Append, shared writable mappings, file creation and rename are
outside this interface.
