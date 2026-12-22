# NERFS — Non-Euclidean Reactive File System

> Indulge the Absinthe.

NERFS is a Linux filesystem for configurable graph views. It projects a view
into ordinary paths, files and directories, so standard tools can explore
synthetic content, internal portals and writable native objects without knowing
the graph behind them. Operations observed by an adapter can emit structured
events, and native objects can be retained as snapshots, history and
copy-on-write branches.

The filesystem core is standalone. Absinthe, leases, approval brokers, signed
sessions and process isolation are optional layers that can be attached around
it. Those layers currently exist as an experimental lab stack over synthetic
data. NERFS does not yet protect real host files.

- [Filesystem contract](docs/architecture/filesystem.md)
- [Mounting and adapter guide](fuse/README.md)
- [Architecture overview](docs/architecture/README.md)
- [Threat model and authorization contracts](docs/architecture/security.md)
- [Write contracts](docs/architecture/writes.md)
- [VM testing](vm/README.md)

## What NERFS is

- **View-centered namespace.** A view selects what names, metadata, bytes and
  exits a mount presents. Different views can expose different content at the
  same public path, and an alias declared as a portal can resolve to another
  projected location.
- **Non-Euclidean navigation.** Portals are internal relative symlinks, so
  navigation need not mirror the underlying storage. Linux applies its normal
  symlink-loop limit. The current implementation uses fixed projection
  manifests and portals. Live view replacement and route-dependent graph
  engines remain future work.
- **Reactive observation.** The read-only adapter can emit selected metadata,
  listing, open, read and readlink callbacks. Native mutations have a durable
  commit feed. Consumers receive data without becoming part of the filesystem
  request path, and dropped events remain measurable.
- **Native state.** A separate native store holds bounded files, directories,
  stable object identities, snapshots, history, sparse copy-on-write branches,
  three-way merges and rollback-safe restores. Graph views can bind synthetic
  entries to native objects or expose one mutable native tree.
- **Optional layers.** NERFS does not require Absinthe, a lease, a broker or a
  particular authentication method. Those concerns belong above the filesystem
  and can be added independently.

The wider graph model, content providers, generation publishing and
transactional reactions are described in the
[filesystem contract](docs/architecture/filesystem.md). The present checkout
implements the fixed-projection and native-storage subset described below.

## Current bindings

The current code exposes four kinds of interface: mounted filesystems, installed
CLIs, event and control protocols, and compiled policy or host-adapter
libraries. There is no stable general-purpose language SDK yet.

### Mounted filesystems

| Binding | Current behavior |
| --- | --- |
| `nerfs-mount MANIFEST MOUNTPOINT` | Read-only fixed projection of synthetic text, hexadecimal binary files, directories and portals. Manifests are limited to 1 MiB and 255 declared entries plus the implicit root. |
| `nerfs-mount ... EVENT_FD EVENT_MASK` or `--rules RULES EVENT_FD` | Same projection with a structured event pipe. A mask uses operation bits `1` metadata, `2` listing, `4` open, `8` read and `16` readlink. Rules are `[operation, path, outcome]` arrays with up to 64 entries. |
| `nerfs-native-mount DATABASE MOUNTPOINT` | Read-write flat node store backed directly by SQLite. Writes stage privately, `fsync` commits, and a dirty close reports `EIO` and discards staged bytes. |
| `nerfs-native-mount DATABASE MOUNTPOINT --manifest MANIFEST` | Graph view containing synthetic files, portals and native objects or one mutable `native-dir` tree. Descriptor close or `fsync` publishes changes, so ordinary `cp` works. Concurrent edits are rejected with `ESTALE`. |
| `nerfs-mirror [--live \| --lab-cellar] MOUNTPOINT` | Embedded synthetic lab graph from checked Briev fixtures. Static mode has no lease. Leased modes grant 60 seconds, enforce expiry on callbacks and accept `SIGUSR1` for withdrawal. |
| `nerfs-workspace-mount CLIENT_SOCKET MOUNTPOINT` | Broker-backed single `/record` file. Replacements require one-shot operator approval. A successful `fsync` commits and a dirty close reports `EIO`. |
| `nerfs-nodes-mount CLIENT_SOCKET MOUNTPOINT` | Broker-backed flat directory of named nodes. Create, replace, truncate, rename and unlink require exact approval. Append and truncate-only operations are exposed through the broker RPC. |

Native objects are limited to 4096 bytes. Append mode and synchronous-open flags
are unsupported. When a scoped signed session is active, broker-backed mounts
revalidate protected reads on held handles: expiry or revocation returns
`EACCES`, and a renamed or unlinked node returns `ENOENT`.

`nerfs-mount` also accepts an internal `--native SOCKET` endpoint used by
`nerfs-native-mount --manifest`. The Python launcher creates that endpoint for
the lifetime of the mount. The flat `nerfs-native-mount` path uses an installed
private adapter for the same local SQLite store.

### Installed CLIs

- **`nerfs-nodes DATABASE <command>`** operates the native node console.
  - Data: `init`, `create`, `replace`, `append`, `truncate`, `rename`,
    `delete`, `cat`, `list`, `receipt`.
  - Views and history: `export-view`, `save-view`, `list-views`,
    `export-history`, `fork-view`, `merge-view`, `restore-view`.
  - Events: `enable-events`, `set-event-rules`, `events`, `ack-event`.
- **`nerfs-workspace DATABASE <command>`** operates the original local record
  store with `init`, `replace` and `receipt`.
- **`nerfs-broker DIRECTORY --client-uid UID`** starts the approval broker and
  its operator/client Unix sockets. `nerfs-broker DIRECTORY --operator` connects
  the JSON operator console to an existing broker.
- **`nerfs-client DIRECTORY OPERATION EXPECTED SOURCE`** submits one record
  replacement proposal to the broker.
- **`nerfs-session ... -- COMMAND`** creates a challenge-bound, isolated lab
  session. It enrolls or uses an Ed25519 trust store, signs a broker challenge,
  drops to a distinct UID, uses bubblewrap or setpriv confinement, applies
  resource limits and seccomp, and can add Landlock or network isolation.
- **`nerfs-trust <command>`** manages launcher keys with `keygen`, `enroll`,
  `revoke`, `list` and `verify-grant`.
- **`nerfs-audit <command>`** verifies audit state with `head`, `init`,
  `checkpoint`, `verify` and `verify-chain`.
- **`nerfs-absinthe`** runs the interactive Absinthe demo. With `--mount BINARY`
  it can mount a public graph after passage. `python3 -m absinthe` provides the
  same simulator from the checkout.
- **`nerfs-trace`** runs the compiled Briev session trace against normalized
  event tokens. It models the journeys, leases and read fixtures without host
  access or authorization.

The mount commands are also installed CLIs. The `nerfs-mirror`, `nerfs-mount`,
`nerfs-workspace-mount`, `nerfs-nodes-mount` and `nerfs-native-mount` forms above
are their complete command-line surfaces.

### Events and control interfaces

- **Projection event pipe.** `nerfs-mount` writes newline-delimited JSON records
  to a caller-supplied file descriptor. Records carry a mount-local sequence,
  operation, projected inode, result, rule number and cumulative drop count.
  Cached operations may never reach the adapter. A full or closed pipe drops
  events without changing filesystem results. In rules, outcome `0` matches any
  result, `1` matches success, `2` matches errors and `3` matches nonempty
  reads.
- **Durable node commit feed.** `nerfs-nodes enable-events` turns on the SQLite
  feed. `set-event-rules` selects `[kind, name]` entries, where kind `0` matches
  all and `1` through `6` select create, replace, append, truncate, rename and
  delete. `events` returns pending metadata records in transaction order, and
  `ack-event` removes acknowledged records. Exact mutation retries do not
  enqueue duplicate events.
- **Broker control sockets.** `nerfs-broker` serves `operator.sock` and
  `client.sock` using Unix `SOCK_SEQPACKET` connections and kernel peer
  credentials. Clients exchange bounded JSON packets for inspection, approval,
  revocation, commit, receipt, node reads and commits, and snapshots.
- **Session capability.** In a signed `nerfs-session` launch, a 32-byte random
  token is passed through a sealed memfd named by `NERFS_SESSION_TOKEN_FD`. A
  client connection must send a matching `bind` command before the broker
  admits other client commands.
- **Briev trace commands.** `nerfs-trace` accepts normalized session events and
  read-only fixture commands, and supports `--profile PIECE FORWARD TURN`. It is
  a verification and modelling surface, not a credential or access mechanism.

### Compiled policy libraries and adapters

The installed package includes six checked Briev policy libraries under
`libexec/nerfs`:

| Library | Responsibility |
| --- | --- |
| `libnerfs-workspace.so` | Record lifecycle, approval phases, deadlines and replay decisions |
| `libnerfs-scope.so` | Workspace and operation scope, prefix matching, uses and expiry |
| `libnerfs-nodes.so` | Node names, payload bounds, request keys and generation transitions |
| `libnerfs-audit.so` | Audit vocabulary, field validation and chain-hash predicate |
| `libnerfs-origin.so` | Signed-origin grant bounds, UID and deadline checks |
| `libnerfs-access.so` | Live protected-read decisions for records and nodes |

Their Briev sources are in `briev/`. Session and projection models also compile
from Briev in `briev/session.bv`, `briev/projection.bv` and
`briev/manifest.bv`. Python host modules supply sockets, SQLite transactions,
OpenSSL Ed25519 operations, clocks, capability binding and FUSE adaptation. The
installed adapters include `workspace_broker.py`, `workspace_client.py`,
`workspace_session.py`, `workspace_policy.py`, `workspace_scope.py`,
`workspace_nodes.py`, `workspace_nodes_rpc.py`, `workspace_audit.py`,
`workspace_origin.py`, `workspace_trust.py`, `workspace_access.py`,
`workspace_native_mount.py`, `workspace_record.py`, `workspace_console.py`,
`workspace_trust_cli.py`, `workspace_audit_cli.py`, `workspace_nodes_console.py`,
`workspace_session_binding.py`, `workspace_seccomp.py`,
`workspace_isolation.py`, `absinthe.py`, `fairy.py`, `nerfs.py` and
`mount_session.py`.

The C adapters live in `fuse/`. `fuse/projection_native.h`, `fuse/nodes_rpc.h`
and `fuse/record_rpc.h` define private request formats between adapters, not a
stable external protocol. The supported integration surfaces remain filesystem
operations, installed CLIs, event streams, broker sockets and the compiled policy
libraries.

## Intended ecosystem

NERFS is intended to be the filesystem substrate rather than the whole security
product. The layers around it should be optional and independently replaceable:

1. **NERFS core.** Graph and view description, path and object resolution,
   projections, portals, native persistence, history and event generation.
2. **Providers.** Today the core serves synthetic, native and snapshot/overlay
   data. The intended model also allows backed external stores, generated
   content and pinned external objects.
3. **Observers and controllers.** Observers consume read and commit streams for
   monitoring, indexing or response. Controllers will eventually publish new view
   generations or manage mounts. A future transactional reaction layer would
   recover pending effects after a crash and deduplicate retries. The current
   release provides event delivery without arbitrary shell hooks inside the
   filesystem.
4. **Security and operations layers.** Leases, approval brokers, scoped
   sessions, signed origins, audit retention, runtime confinement and incident
   access can wrap NERFS without changing the filesystem contract. Absinthe and
   the broker/session lab are the first concrete examples.
5. **Presentation and access paths.** Stock Linux applications and file managers
   should remain the primary clients. Absinthe adds the ritual interface, and a
   future WSL/Wine-style façade could become the ordinary entry point described
   in the incident-access proposal.

The following parts of that ecosystem are designed or proposed, not yet
implemented as production features:

- live view/manifest replacement and controller-published generations;
- backed, generated and external object providers;
- cross-database byte sharing and larger native objects;
- transactional reaction recovery and bounded reaction chains;
- hardware-backed operator identity, a trusted display or Totem, external
  checkpoint retention and independent recovery;
- a production WSL/Wine boundary and isolation from real host data;
- complete graphical file-manager conformance.

See [the architecture overview](docs/architecture/README.md),
[rituals and the Totem](docs/architecture/rituals.md),
[the Bridge of Death](docs/architecture/bridge.md) and
[incident access](docs/architecture/incident-access.md) for the intended
systems design.

## Try the filesystem

In this Linux VM capture, two NERFS mounts show different contents at
`hall/report`. A portal gives the same inode another path, and a file read
emits a configured event.

![Terminal output showing two NERFS views, a shared inode through a portal, and a read event](docs/images/nerfs-terminal-demo.png)

Build and stage the current checkout:

```sh
stage=$(mktemp -d /tmp/nerfs-stage.XXXXXX)
make install PREFIX=/usr DESTDIR="$stage"
```

Mount a native graph with synthetic content, an internal portal and a writable
tree:

```sh
work=$(mktemp -d /tmp/nerfs-try.XXXXXX)
mkdir "$work/mnt"

cat > "$work/view.json" <<'JSON'
[["/synthetic"],
 ["/synthetic/hello.txt","Synthetic preview"],
 ["/portal","portal","/synthetic"],
 ["/work","native-dir",""]]
JSON

"$stage/usr/bin/nerfs-native-mount" "$work/native.db" "$work/mnt" \
  --manifest "$work/view.json" &
pid=$!
sleep 1

cat "$work/mnt/portal/hello.txt"
printf 'copied through close\n' > "$work/source.txt"
cp "$work/source.txt" "$work/mnt/work/copied.txt"
cat "$work/mnt/work/copied.txt"

fusermount3 -u "$work/mnt"
wait "$pid"
```

For the immutable graph adapter, event rules, snapshots, branches,
`nerfs-nodes`, broker mounts and signed sessions, see
[the mounting guide](fuse/README.md) and
[the write contracts](docs/architecture/writes.md).

## Absinthe lab walkthrough

Absinthe is an interactive demonstration built on top of the same concepts. The
simulator itself runs in one Python process. It uses synthetic fixtures and
does not grant host-data access. Run `make demo` with Python 3.10+ and Make.

At the lab prompt, type these lines. **Never enter a password.** Input is
visible.

```text
wsl
cd glade
absh
ls -a
cat .fairy
greet fairy
take key
mash fj;kdlsa
```

If you see **Free probe**, enter `ok` to simulate a successful identity check,
or `fail` to return to the Mirage. Once the key is warm, follow the default
horse-faced insult.

```text
go north
go north
go east
open door with key
pass door
cat ledger
cd still
cat recipe
cd still
pwd
```

You should be back in `/cellar`. Wait out the minute and try `cat ledger` again.
The ledger disappears. Use `leave` to return early or `exit` to quit.

### The paper compass

The fairy gives you the piece. Your paper rule supplies forward and which way
to turn. The default is north and right, making the side step east. For another
setup run `python3 -m absinthe --piece knight --forward west --turn left`. That
knight walks west, west, south.

| Insult | Footsteps |
| --- | --- |
| Horse-faced (knight) | Forward, forward, side |
| Tower (rook) | Forward three times |
| Crooked bishop | Forward, side, forward, side |
| Pawn | Forward once |

### Rules of the experiment

- Only `wsl` leaves the Mirage. From WSL, `cd /mnt/c` returns there. Only
  `absh` in the glade reveals the fairy. Leaving the glade clears the ritual.
- Greet once. Taking the key asks for a mash and sometimes a simulated identity
  result. Any nonblank mash counts. Extra probes are free. At that prompt
  `cancel` clears the ritual and an unexpected answer resets to L0.
- [The parser](fairy.py) counts ritual actions in order. Looking around is free.
  A wrong move sticks. Skipping the key, repeating the greeting or passing before
  opening the door sends you to the reflection.
- All eight knight paths show the same cellar. Seven share one mirror graph with
  its own fixtures. Both sides expire 60 seconds after passage, even in the
  still. The next command then runs in L0. There is no in-shell victory
  indicator.

The compass is a demo setting visible to the launching process. There is no
USB device or independent confirmation channel. The tests inspect internal room
identity to distinguish the two outcomes.

[Absinthe](absinthe.py) owns the session clock and transitions. [NERFS](nerfs.py)
maps literal names to synthetic files and doors. Run
`python3 -B -m unittest test_absinthe` for the contract examples in
[test_absinthe.py](test_absinthe.py).

## Multi-node workspace and signed sessions

The lab broker exposes the same one-shot approval model through two installed
writable FUSE surfaces. `nerfs-workspace-mount` keeps the original single
`/record` file. `nerfs-nodes-mount` exposes a flat directory of named synthetic
nodes:

```sh
nerfs-broker STATE --client-uid 100001
nerfs-nodes-mount STATE/client.sock /path/to/mount
```

A workspace-UID process can list and read nodes. Creating, writing with
`fsync`, renaming and unlinking each wait for an exact operator approval. A
dirty close discards staged bytes, a stale generation returns `ESTALE`, and the
operator can resolve durable receipts with `node_receipt`. See
[the write contract](docs/architecture/writes.md).

For a signed launcher session, create and enroll the launcher key and initialize
the signed audit checkpoint if audit logging is enabled:

```sh
nerfs-trust keygen launcher.pem launcher.pub
nerfs-trust enroll trust.json launcher.pub
nerfs-audit init audit.jsonl \
  --log-id ws-demo --checkpoint audit-head.json \
  --signing-key launcher.pem --public-key launcher.pub
```

`nerfs-session` creates an operator-owned state tree, starts the broker before
binding any socket, receipts a fresh challenge nonce, signs that challenge with
the enrolled Ed25519 key and launches the requested command as a distinct UID.
The child receives a random 32-byte session token through a sealed memfd and
file descriptor, never as an environment value. Broker and FUSE reads are
rechecked against the live Briev scope: held handles fail with `EACCES` after
expiry or revocation, and renamed or unlinked nodes return `ENOENT`. Seccomp is
enabled by default, with Landlock and bubblewrap composable around it:

```sh
nerfs-session --client-uid 100001 \
  --workspace ws-demo --allow-operation node: --scope-prefix \
  --scope-uses 4 --scope-ttl 60 \
  --state /path/to/operator-state --workspace-dir /path/to/client-work \
  --signing-key /path/to/launcher.pem --public-key /path/to/launcher.pub \
  --trust-store /path/to/trust.json \
  --audit-log /path/to/audit.jsonl --audit-checkpoint /path/to/audit-head.json \
  --sandbox setpriv -- /bin/sh
```

The broker-issued challenge binds the session ID, nonce, client UID and
boot-clock window. The signed grant adds workspace, operation, prefix, uses and
deadline. Challenge files are consumed once, the pinned audit checkpoint must be
a signed prefix of the existing log, and no broker socket is bound before both
checks pass. After a clean shutdown the launcher signs the new audit head into
the checkpoint. `nerfs-audit verify` checks the signature and log prefix later,
and `nerfs-audit checkpoint` updates the pin for a manual broker run. Omitting
`--trust-store` keeps the explicit ephemeral/direct lab fallback. A software
key, optional namespaces and a local checkpoint file are not hardware identity
or independent recovery. Externally retaining the signed checkpoint remains the
operator's responsibility. See
[signed origin and isolation](docs/architecture/security.md) and
[incident access](docs/architecture/incident-access.md) for the remaining
production limits.

## Before anything gets real

The Python demo runs in one process. Anyone can read the fixtures or script the
whole ritual. A mash proves neither identity nor human presence. The dotfile is
a cue anyone can copy. The Python demo has no Bash execution, mount, Wine, WSL,
password verifier or host access control.

The first usability experiment is to compare uninterrupted admin tasks with and
without the lease. Count lost work and extra prompts, including for people using
paste or assistive input. Never silently redirect real writes when a lease
expires.

For a systems prototype, start in a disposable VM with synthetic data. Keep real
authentication on a separate trusted surface before either gate. Test that only
the intended session namespace can reach the broker, then check open handles
across expiry before introducing writes.

## Development and verification

The build requires Linux with FUSE 3 and json-c development files, Make, a C
compiler, `llvm-extract`, Clang compatible with Briev IR, Python 3.10+ and a
matching Briev compiler and standard library. The defaults use the sibling
`../briev-lang` checkout and `/scratch/briev-builds/nerfs`. Override `BRIEV_ROOT`,
`BRIEVC` or `BUILD_DIR` as needed. Read the [build guide](fuse/README.md) before
building from source.

Common checks:

```sh
make test
make check-projection
make check-mirror
make smoke-install
sh vm/quick-test.sh
```

`vm/quick-test.sh` stages the current checkout and boots a disposable QEMU
guest. The default focused run checks the native filesystem. Use `--full` for
the broker, node-mount, origin and shutdown checks, `--editor` to include Vim,
`--benchmark` for the mounted benchmark, or `--kernel PATH` to select a kernel.
See the [VM guide](vm/README.md) for the direct harness and measured baseline.

## License

Copyright © 2026 Randy Smits-Schreuder Goedheijt.

NERFS and Absinthe are distributed under the [GNU General Public License, version 2 only](LICENSE) (`GPL-2.0-only`). See the license for redistribution terms and the warranty disclaimer.
