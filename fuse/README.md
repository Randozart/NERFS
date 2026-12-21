# NERFS — Non-Euclidean Reactive File System

The Absinthe lab adapter mounts read-only synthetic graphs. Its build runs two
checked Briev journeys and embeds their ledger and recipe in a libfuse3
executable. Both graphs present the same paths and public text. Their
internal graph and fixture IDs differ.

| Invocation | View |
| --- | --- |
| `nerfs-mirror MOUNTPOINT` | Static mirror |
| `nerfs-mirror --live MOUNTPOINT` | Mirror with a 60-second lease |
| `nerfs-mirror --lab-cellar MOUNTPOINT` | Cellar with a 60-second lease |

Both leased modes replay a built-in Briev journey. Anyone who can run the
program can select either public graph. The lab accepts no credentials or
backing directory and serves only embedded fixtures.

## Interactive mount

Run the installed launcher with the installed adapter.

```sh
"$HOME/.local/bin/nerfs-absinthe" --mount "$HOME/.local/bin/nerfs-mirror"
```

Follow either journey from the [lab walkthrough](https://github.com/Randozart/NERFS#take-a-walk). After
`pass door`, the launcher prints a temporary path that ordinary Linux
tools can read. The lease starts at passage using CLOCK_BOOTTIME, so mount
startup uses part of the 60 seconds. Use `leave`, `exit` or EOF to detach.
The FUSE adapter enforces expiry even while the prompt is idle. After expiry
the next command returns the interactive session to the facade and detaches
the expired mount.

## Leased mounts

For manual use, pass one of the lease options before the empty mountpoint.
The foreground daemon creates a new Briev session at startup. The timer starts
before mounting. Activity never renews it. Send SIGUSR1 to that live
daemon to withdraw early. The next callback observes the withdrawal.
After closure, unmount with fusermount3 as shown below.

The build extracts the scalar functions step, tick_stage, remaining and
fixture from the same LLVM IR as the trace. The single-threaded adapter
uses Linux CLOCK_BOOTTIME so elapsed time includes suspend. It advances
the Briev countdown on demand, checks the graph and fixture ID on opens and
reads, and checks time again before returning bytes. Live opens use
direct I/O to bypass the file page cache. Entry and attribute timeouts
are zero. After closure, ordinary file reads, directory opens and
listings, and link target requests return EACCES. Root attributes remain
available for unmounting. The daemon checks the lease again before replying
with directory entries or a symlink target. An interrupted listing returns
an error for the batch. An interrupted link read clears the target.

After closure, stat, lstat and fstat on non-root objects return EACCES
in the tested Linux configuration. The daemon checks the lease before
assembling these attributes and again before returning them. It clears
a pending result on denial. Root stat and fstat remain available directly.
Reaching the root through still/still requires a link lookup and is denied.

A held directory descriptor does not preserve listing rights. A held
O_PATH symlink descriptor does not preserve readlink rights. A client
may still have names or targets buffered before closure. The tests issue
fresh requests and make no claim that Linux invalidates every path handle.

The smoke tests compare held and duplicate descriptors, fresh opens and
one-byte read-only mappings. On Linux 7.3.5-2-cachyos with libfuse3 3.18.3,
both mapping types worked on the static mount. Live shared mappings were
refused. After either expiry or withdrawal, fresh private faults raised
SIGBUS on both existing and new mappings. An isolated reader could still
read its previously faulted private page in some runs. In another expiry
run that same access raised SIGBUS. Treat the whole page as disclosed
on first access. Both fixtures fit in a page each.

When a read loses authorization during the copy, the callback clears its
copied range and returns EACCES. The final check cannot prevent delivery
of a reply already authorized or erase bytes in a client. Do not rely on
this mount to revoke data already seen by a process.

A separate nerfs-trace process has its own
state and cannot control a mount.

## Build and stage

Build on Linux with Make, a C compiler, pkg-config, libfuse3 development
headers, json-c development headers, llvm-extract and Clang compatible with Briev IR, Python 3.10+ and a matching Briev compiler and standard library.
The build defaults to a sibling briev-lang checkout. Set BRIEV_ROOT and
BRIEVC for other locations. BUILD_DIR must be writable and executable.

To check the installed binary in temporary mounts, run the following from
the NERFS checkout.

```sh
make smoke-install
```

The target uses a private staging directory under TMPDIR or /tmp and removes
it on exit. It runs the static check and tests withdrawal and expiry on both
leased graphs with the staged binary. Each check creates and detaches its own
temporary mount using /dev/fuse and fusermount3. Allow just over two minutes
for the two expiry checks. The target also runs both installed interactive
journeys and checks their cleanup.

To keep a staged copy for inspection, supply your own DESTDIR.

```sh
stage=$(mktemp -d)
make check-mirror install PREFIX=/usr DESTDIR="$stage"
python3 -B fuse/smoke.py "$stage/usr/bin/nerfs-mirror"
```

The callback tests in `make check-mirror` require no mount privileges.

## Install for one user

```sh
make install PREFIX="$HOME/.local"
mkdir -p "$HOME/nerfs-demo"
"$HOME/.local/bin/nerfs-mirror" "$HOME/nerfs-demo"
```

Use a new empty directory owned by your account. The process stays in the
foreground. From another terminal try the following.

```sh
cat "$HOME/nerfs-demo/ledger"
cat "$HOME/nerfs-demo/still/recipe"
cat "$HOME/nerfs-demo/still/still/ledger"
fusermount3 -u "$HOME/nerfs-demo"
```

The second still is a relative symlink to its parent. Following it returns
to the mount root. Normal Linux symlink traversal limits apply. The mount
uses ro, nodev, nosuid, noexec and default_permissions with no allow_other.
Runtime requires Linux FUSE, libfuse3 and fusermount3. The adapter and trace run without Python or a Briev checkout. The
interactive launcher uses Python 3.10+.

Under PREFIX, install places the mirror and diagnostic trace in bin as
nerfs-mirror, nerfs-trace, nerfs-absinthe, nerfs-workspace, nerfs-broker,
nerfs-client, nerfs-nodes, nerfs-workspace-mount, nerfs-trust and
nerfs-audit, this guide in share/doc/nerfs/README.md,
the trace guide in share/doc/nerfs/trace.md and the GPLv2 license in
share/licenses/nerfs/LICENSE. The libexec/nerfs directory also contains the
compiled Briev policy libraries (`libnerfs-workspace.so`, `libnerfs-scope.so`,
`libnerfs-nodes.so`, `libnerfs-audit.so`, `libnerfs-origin.so`,
`libnerfs-access.so`) and their Python adapters. The trace guide uses build-tree paths.
Substitute the installed nerfs-trace executable for the session binary.
No service, fstab entry, setuid program or startup mount is installed.


## Multi-node workspace and signed sessions

The writable single-record mount above remains `nerfs-workspace-mount`. The
installed package also includes `nerfs-nodes-mount CLIENT_SOCKET MOUNTPOINT`,
which exposes the broker's flat multi-node namespace: reads show committed
generations, create/write/truncate stage through broker approval, `fsync`
commits a full replacement, dirty close reports `EIO`, stale generations
report `ESTALE`, and rename/unlink wait for exact operator approval. Append
and truncate-only operations are available through the broker RPC rather
than pathname APIs; `O_APPEND` is rejected by the mount. See
[the write contract](../docs/architecture/writes.md#mounted-node-namespace).

`nerfs-session` is the challenge-bound, isolated lab launcher. Enroll the
launcher public key in an owner-only trust store, then pass it with the key
paths:

```sh
nerfs-trust keygen launcher.pem launcher.pub
nerfs-trust enroll trust.json launcher.pub
nerfs-audit init audit.jsonl --log-id ws-demo --checkpoint audit-head.json \
  --signing-key launcher.pem --public-key launcher.pub
nerfs-session --client-uid 100001 \
  --workspace ws-demo --allow-operation node: \
  --scope-prefix --scope-uses 4 --scope-ttl 60 \
  --state /path/to/operator-state \
  --workspace-dir /path/to/client-work \
  --signing-key /path/to/launcher.pem \
  --public-key /path/to/launcher.pub \
  --trust-store /path/to/trust.json \
  --audit-log /path/to/audit.jsonl --audit-checkpoint /path/to/audit-head.json \
  --sandbox setpriv -- /bin/sh
```

It creates the operator-owned state tree, waits for a broker-issued nonce,
signs the challenge with the enrolled key, starts `nerfs-broker` and launches
the command under a distinct UID with `no_new_privs`, resource limits and a
scrubbed environment. The child inherits a sealed session-token memfd through
`NERFS_SESSION_TOKEN_FD`; the broker requires a per-connection `bind` before
other client commands. With audit enabled, the broker verifies the signed
checkpoint prefix before binding sockets and the launcher updates the
checkpoint after a clean shutdown; `nerfs-audit verify` checks it later.
Seccomp is enabled by default (`--no-seccomp` is an explicit diagnostic
switch). `--sandbox bwrap` adds namespace and read-only
runtime confinement; `--network isolated` requires bwrap; `--landlock` now
composes directly in setpriv mode and inside bubblewrap via inner setpriv.
Without `--trust-store` the launcher uses the explicit ephemeral/direct lab
fallback and is not production identity. Run it only where the launcher can
drop privileges (root, CAP_SETUID or a user namespace).

Held FUSE handles recheck Briev read authorization before returning cached
bytes: expiry or revocation returns `EACCES`, and a node renamed or unlinked
after open returns `ENOENT`. Installed paths also include
`libnerfs-origin.so`, `libnerfs-access.so`, `libnerfs-nodes.so`,
`nerfs-nodes-mount`, `nerfs-session`, `nerfs-nodes` and the Python adapters
`workspace_nodes_rpc.py`, `workspace_origin.py`, `workspace_trust.py`,
`workspace_access.py`, `workspace_session_binding.py`,
`workspace_seccomp.py`, `workspace_isolation.py` and `workspace_session.py`.
The QEMU smoke exercises multi-node mounts and the challenge-bound session
with seccomp and replay rejection; `make smoke-install` checks the host
stage, graph mounts, console and node console.

## Configurable read-only projections

The installed `nerfs-mount MANIFEST MOUNTPOINT` serves an immutable
synthetic tree independently of Absinthe. Start it in the foreground
with an empty directory as the mountpoint. For example, save this UTF-8
JSON as `view.json`.

```json
[["/hall"], ["/hall/report.txt", "Synthetic report\n"]]
```

```sh
mkdir -p "$HOME/nerfs-view"
nerfs-mount view.json "$HOME/nerfs-view"
```

In another terminal, read `$HOME/nerfs-view/hall/report.txt` or browse the
mount in a file manager. Unmount with `fusermount3 -u "$HOME/nerfs-view"`.
The manifest is limited to 1 MiB and 255 entries plus the implicit root.
Entries are arrays containing an absolute path and optional file text.
A path alone declares a directory. Parents must precede their children.
A three-element entry such as `["/hall/home", "portal", "/"]` declares a
portal to another entry in the same manifest. Targets can appear later
in the manifest. The mount exposes a relative symlink and Linux applies
its normal limit to chains of links.
Each process loads one manifest snapshot. Editing the input affects
future mounts. Automated checks run with `make check-projection`.
Briev decodes the JSON manifest, checks parent edges and resume positions,
and bounds reads. The libfuse adapter supplies Linux metadata and
holds the projected entries for the lifetime of the mount.

An observer can pass the write end of a dedicated pipe using
`nerfs-mount MANIFEST MOUNTPOINT EVENT_FD EVENT_MASK`. Pass a mask from
1 to 31 by adding the desired operation values. Metadata resolution is
1, directory enumeration is 2, open is 4, read is 8, and readlink is 16.
The read end receives versioned JSON lines. Each records a mount-local
sequence, operation, projected inode, result and cumulative drop count.
Inode zero denotes an unresolved name. Result is the callback's return
value, including negative errno or a read byte count. The pipe identifies
the mount instance and the launcher supplies its manifest identity.
Cached operations may never reach the callback. A full or closed
pipe drops the event without changing the filesystem result. Sequence
gaps show missing records, and shutdown reports the total on stderr.

Use `nerfs-mount MANIFEST MOUNTPOINT --rules RULES EVENT_FD` to select
specific callbacks and outcomes. `RULES` is a JSON array of up to 64
`[operation, path, outcome]` entries. Use the same operation numbers as
above. Supply an exact projected path or `"*"` to match any inode,
including failed lookups. Outcome `0` matches all results, `1` matches
success, `2` matches errors, and `3` matches reads returning bytes.
For example, `[[8, "/hall/report.txt", 3], [1, "*", 2]]` emits successful
nonempty reads of the report and failed metadata callbacks. Each matching
rule emits its own event in declaration order. The `rule` field is its
one-based position. In mask mode, `rule` is zero.

To publish the current contents of a persistent node store as a flat
read-only view, run `nerfs-nodes DATABASE export-view > view.json` and
mount the result. The exporter reads names and bytes in a single SQLite
snapshot and rejects data that exceeds the manifest or Linux name limits.
The `["/file", "hex", "00ff"]` entry form preserves binary data. The
published view stays stable as later transactions update the database.
Use `nerfs-nodes DATABASE save-view NAME` to retain that snapshot,
`list-views` to list names, and `export-view --snapshot NAME` to export
the retained version. Snapshot names are immutable. Saving captures a
coherent read of the store and commits that captured manifest under the
requested name even if a concurrent writer has since advanced a node.
Use `nerfs-nodes DATABASE export-history > history.json` to browse the
retained versions together under `/history/NAME` in a mounted view.

`nerfs-nodes DATABASE enable-events` enables a durable feed for future
node commits. `events` prints up to 256 pending records in transaction
order. After completing its work, a consumer calls `ack-event SEQUENCE`.
Use the database identity and sequence to deduplicate delivery. Pending
events survive restart and an exact mutation retry does not enqueue a
second event. Events contain metadata and omit file bytes. A consumer
must acknowledge events to keep the queue from growing.

Use `nerfs-nodes DATABASE set-event-rules RULES.json` to replace the
commit feed's selection. Each JSON rule is `[kind, name]`. Kind `0`
matches all operations. Kinds `1` through `6` select create, replace,
append, truncate, rename and delete respectively. A name of `null`
matches every name. A rename can match either its source or target.
For example, `[[2, "report"], [5, "report"]]` selects replacements
and renames involving `report`. Overlapping rules emit one record per
commit. An empty array disables future events. Rule changes preserve
pending records, and `enable-events` restores the unfiltered feed.

`nerfs-nodes DATABASE fork-view BRANCH_DATABASE` creates an independent
editable branch of a native store. It stores one self-contained base
snapshot at fork time. Changed files get private rows on first edit.
Deletions mask inherited names without copying their contents.
Existing full-copy branches keep their storage layout. Use a NERFS
version that supports sparse branches when opening new branch databases.
Export and mount either store using the
same view commands. `nerfs-nodes DATABASE merge-view BRANCH_DATABASE`
uses the original fork as the base for a three-way merge. Changes are
compared by name and bytes. A conflicting edit or deletion rolls back
the entire merge. The branch database remains available after merging.

`nerfs-nodes DATABASE restore-view SNAPSHOT RETAIN_AS` restores a
retained native view in one transaction. It first saves the previous
head under `RETAIN_AS` and rejects an already-used retention name.
An existing read-only mount keeps the view it opened.

`nerfs-native-mount DATABASE MOUNTPOINT` opens the flat node store
read-write for the mounting user. It shares the node adapter's staged
write semantics. Call `fsync` to commit modified file bytes. Closing a
dirty handle without a successful sync discards its staged bytes.
Use `nerfs-mount` for the immutable graph and history projections.

To edit existing native objects through a graph, run
`nerfs-native-mount DATABASE MOUNTPOINT --manifest view.json`. A manifest
entry such as `["/hall/report.txt", "native", "report"]` binds a visible
file to the native object named `report`. The same manifest can include
synthetic files and portals. An alias declared as a portal to
`/hall/report.txt` resolves to the same projected inode.

Each open gets a private snapshot. A successful close or `fsync` publishes
that handle's changes to the chosen database. Repeated descriptor closes
without new writes do not commit again. Fresh opens through either path
see the committed bytes. An intervening write, delete, or rename causes
a stale handle's commit to fail with `ESTALE`. Commit rules match the
native object name. Manifest entries are fixed at mount time.
The native file size limit is 4096 bytes. Append mode and synchronous-open
flags are unsupported. Ordinary copy tools can create and close files
without an explicit `fsync`; the commit returns an error if it cannot
publish.

Add `["/work", "native-dir", ""]` to expose a mutable tree in the
graph. Existing flat native files appear at its root. Create nested
directories with `mkdir` and remove empty directories with `rmdir`.
Regular files can move between directories in the same tree and replace
an existing file. Directory moves carry the entire subtree and can
replace an empty directory. Moving a directory into its own subtree
fails. Open file handles keep their identities across a directory move.
Editors can create a temporary file, sync it, then rename it over the
destination. The rename commits as one transaction and can emit one rename
event. A handle opened before replacement keeps its original bytes and
receives `ESTALE` if it attempts to commit. A handle to the moved source
can continue to write at its new location as long as its content version
still matches. Use Vim with `backupcopy=no` for the tested
backup-and-save workflow.

Directory listings are pinned for each open directory stream. The
standalone mount publishes file bytes on successful close or `fsync`.
The namespace operations are durable when they return. Commit rules can
match relative tree paths such as `project/note`. Kinds `7` and `8`
select directory creation and removal. Fork, export, history, merge, and restore retain
nested and empty directories. Merge rejects conflicting file or
directory changes, including a directory removal that would orphan a
file added by the other side. Restore retains the prior tree under the
requested name. Branches forked from nested stores before directory
baselines were recorded need a fresh fork to merge.
Synthetic entries and portals retain their manifest-defined names.
