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
