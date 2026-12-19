# Isolated VM smoke test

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

With a complete staged install, the harness also tests the writable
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
