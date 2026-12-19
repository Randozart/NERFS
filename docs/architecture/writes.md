# Persistent workspace writes

The first persistent operation replaces one fixed synthetic record. The
cellar and mirror mounts continue to serve their immutable fixtures. A
trusted workspace can eventually submit the record replacement after a
broker checks the caller, scope and lease. The storage interface accepts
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

The repository includes a standalone storage prototype and tests for lease
rollback, process exit before commit and retries after a lost reply. The
storage API expects the workspace controller to supply the admission check.
Connecting that controller to a trusted approval path is a separate
milestone.
