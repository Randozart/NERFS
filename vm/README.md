# Isolated VM smoke test

## Quick VM test

Run the current checkout with one command from any directory:

```sh
sh vm/quick-test.sh
```

The wrapper builds and stages NERFS into a temporary `DESTDIR` under
`/scratch/briev-builds` when available, otherwise `$TMPDIR`. It finds the
running kernel under `/usr/lib/modules/$(uname -r)/vmlinuz`, boots the isolated
QEMU guest, and removes the staging directory when done. The default focused
mode checks the leased fixtures, graph projections, native writes, portals,
remount and close-commit behavior. Runtime depends on host CPU and TCG speed.

Use `--full` for the complete broker, node-mount, origin and scoped-shutdown
checks. Add `--editor` to include Vim, `--benchmark` to include the mounted
benchmark, or pass a kernel path directly.

```sh
sh vm/quick-test.sh --full
sh vm/quick-test.sh --editor
sh vm/quick-test.sh --kernel /path/to/vmlinuz
```

Set `NERFS_VM_KERNEL` instead of passing a kernel. `BUILD_DIR` and the other
`NERFS_VM_*` environment variables are passed through to the underlying build
and smoke script.

## Direct harness invocation

Run this from the checkout on x86-64 Linux. The guest boots a caller-supplied
bzImage and a temporary initramfs containing the staged adapter, host runtime
libraries and a small set of utilities. QEMU uses software emulation and has
no network interface, persistent disk or shared host directories.

Use a kernel with the serial console, gzip initramfs, procfs, devtmpfs,
FUSE and Magic SysRq built in. Install QEMU, GNU cpio and gzip on the host.

```sh
stage=$(mktemp -d)
make install PREFIX=/usr DESTDIR="$stage"
sh vm/smoke.sh /path/to/vmlinuz "$stage/usr/bin/nerfs-mirror"
```

The guest checks the ledger and recipe on both leased graphs, withdraws
each lease and requires a permission error while the daemon is still
running. It unmounts and waits for each daemon. The harness requires
`NERFS_VM_PASSED` and exits when the guest requests a reboot. A guest
failure or timeout fails the smoke test. The harness removes its temporary
image on exit. The staged package remains at the path you supplied.

A complete staged install also exercises the standalone filesystem. Set
`NERFS_VM_NATIVE_ONLY=1` to run the leased fixtures, graph projections,
and native filesystem checks. Set `NERFS_VM_EDITOR=1` to include Vim from
the host. The focused run covers portals, observer events, conflicting
writers, file and directory moves, native history, and remount persistence.

```sh
NERFS_VM_NATIVE_ONLY=1 NERFS_VM_EDITOR=1 \
    sh vm/smoke.sh /path/to/vmlinuz "$stage/usr/bin/nerfs-mirror"
```

Set `NERFS_VM_BENCHMARK=1` on a complete staging to measure the native
graph during the guest run. The report is one JSON line prefixed with
`NERFS_NATIVE_BENCHMARK`. It includes operation counts, wall throughput,
median and p95 latency, and procfs memory samples. The same driver can
run against an existing writable native directory with
`python3 fuse/benchmark_native.py MOUNTPOINT/work`. It creates a private
temporary subtree and removes it when finished. Use a disposable store
if commit rules or retained receipts make those operations significant.

### Initial mounted baseline

The 20 December 2026 run used Linux `7.3.5-2-cachyos`, QEMU TCG, a
384 MiB guest, commit events enabled, and 12 files of 4 KiB each.
The benchmark ran before the Vim and remount checks in the focused guest.

| Workload | Workers | Operations | Operations/s | Median ms | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Create, write and sync | 1 | 12 | 2.85 | 312.1 | 551.0 |
| Open, stat and positioned reads | 1 | 96 | 4.44 | 156.6 | 577.6 |
| Open, stat and positioned reads | 4 | 96 | 4.08 | 734.1 | 2178.4 |
| Rewrite and sync | 4 | 12 | 2.88 | 868.1 | 2471.2 |

The guest reported 24,412 KiB RSS for the native launcher and 18,256 KiB
for the benchmark driver. This run predates adapter process sampling.
The measurements describe one TCG run on an ephemeral guest store.
Host mounts, physical storage, and other workloads need separate
measurements.

The full staged run also tests the writable
workspace mount. The broker runs under guest UID 0 and the mount and
writer run under guest UID 1. The guest uses a temporary SQLite database. The initramfs includes the
compiled Briev workspace policy and the `_ctypes`/libffi runtime needed to
load it from the Python adapters.
The test checks dirty close, operator denial, expiry, approval, a stale generation
and the committed bytes after remount. The host needs Python with SQLite
and standard Linux utilities including setpriv and GNU tar. The guest also
checks launcher-assigned broker scope, audit JSONL output and the
repeated-interrupt broker shutdown path.

The writable test also stops the broker with a proposal pending. It
requires the writer to receive EIO and checks after restart that the prior
record remains readable and the interrupted operation has no receipt.

The staged guest also checks the multi-node broker namespace and
`nerfs-nodes-mount` (create, write/fsync approval, denial, dirty close, stale
generation, rename, unlink, direct RPC append/truncate/delete and durable
remount), then runs `nerfs-session` under `setpriv` with an enrolled Ed25519
key and trust store: the broker issues a challenge, the child sees UID 1, a
scrubbed environment and rlimits, inherits the session-token memfd, binds a
broker connection, observes `ptrace` denied with `EPERM` by seccomp, and
leaves a verified SHA-256-chained audit log pinned by an updated signed
checkpoint and rejects a truncated log copy. Replayed grants with the old
nonce or wrong UID are rejected without binding sockets. The guest does not
claim hardware identity or a production WSL/Wine boundary; bubblewrap and
Landlock composition are observed in the host kernel tests when supported.
