# Persistent workspace writes

The first persistent operation replaces one fixed synthetic record. The
cellar and mirror mounts continue to serve their immutable fixtures. The [local lab broker](broker.md) checks the caller, fixed operation and
lease before admitting record replacements. The storage interface accepts
bytes, an operation ID and an expected generation. There is no pathname
in the request.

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
