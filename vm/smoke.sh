#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

# Build a disposable initramfs from the staged adapter and its runtime tools.
if [ "$#" -ne 2 ]; then
    echo 'Usage: sh vm/smoke.sh KERNEL STAGED_NERFS_MIRROR' >&2
    exit 2
fi
kernel=$(realpath -e "$1")
mirror=$(realpath -e "$2")
test -r "$kernel"
test -x "$mirror"
binaries=$(dirname "$mirror")
workspace=0
if [ -x "$binaries/nerfs-workspace-mount" ]; then workspace=1; fi

work=$(mktemp -d "${TMPDIR:-/tmp}/nerfs-vm.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/usr/bin" "$root/proc" "$root/dev" "$root/mnt" "$root/etc" "$root/tmp"
install -m755 vm/init "$root/init"

# Preserve loader paths and library names required by each executable.
copy_runtime() {
    source=$1
    name=$2
    install -m755 "$source" "$root/usr/bin/$name"
    LC_ALL=C ldd "$source" > "$work/ldd"
    if grep -q 'not found' "$work/ldd"; then
        cat "$work/ldd" >&2
        return 1
    fi
    awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }' "$work/ldd" > "$work/libraries"
    while IFS= read -r library; do
        if [ ! -e "$root$library" ]; then install -Dm755 "$library" "$root$library"; fi
    done < "$work/libraries"
}

ln -s usr/bin "$root/bin"
ln -s /proc/self/mounts "$root/etc/mtab"
for name in sh mount grep cat cp sleep fusermount3 env chmod mkdir ls stat mkfifo cut; do
    copy_runtime "$(command -v "$name")" "$name"
done
copy_runtime "$mirror" nerfs-mirror
if [ -x "$binaries/nerfs-mount" ]; then
    copy_runtime "$binaries/nerfs-mount" nerfs-mount
fi

# Add the Python runtime and separate-UID mount test when the staging has it.
stage_workspace() {
    copy_runtime "$(command -v python3)" python3
    copy_runtime "$(command -v setpriv)" setpriv
    copy_runtime "$(command -v prlimit)" prlimit
    copy_runtime "$(command -v openssl)" openssl
    copy_runtime "$(command -v dd)" dd
    copy_runtime "$binaries/nerfs-workspace-mount" nerfs-workspace-mount
    copy_runtime "$binaries/nerfs-nodes-mount" nerfs-nodes-mount
    if [ -x "$binaries/../libexec/nerfs/nerfs-native-adapter" ]; then
        copy_runtime "$binaries/../libexec/nerfs/nerfs-native-adapter" nerfs-native-adapter
        install -m755 "$binaries/../libexec/nerfs/workspace_native_mount.py" "$root/usr/bin/nerfs-native-mount"
        install -m755 "$binaries/../libexec/nerfs/workspace_nodes_console.py" "$root/usr/bin/nerfs-nodes"
        install -m644 fuse/smoke_graph_write.py "$root/usr/bin/"
        if [ "${NERFS_VM_BENCHMARK:-0}" = 1 ]; then
            install -m644 fuse/benchmark_native.py "$root/usr/bin/"
        fi
        if [ "${NERFS_VM_EDITOR:-0}" = 1 ]; then
            copy_runtime "$(command -v vim)" vim
        fi
    fi
    install -m4755 "$(command -v fusermount3)" "$root/usr/bin/fusermount3"
    for module in workspace_policy.py workspace_scope.py workspace_broker.py workspace_client.py workspace_record.py workspace_audit.py workspace_nodes.py workspace_nodes_rpc.py workspace_origin.py workspace_trust.py workspace_trust_cli.py workspace_audit_cli.py workspace_access.py workspace_session_binding.py workspace_seccomp.py workspace_isolation.py workspace_session.py; do
        install -m644 "$binaries/../libexec/nerfs/$module" "$root/usr/bin/$module"
    done
    chmod 755 "$root/usr/bin/workspace_client.py" "$root/usr/bin/workspace_session.py" "$root/usr/bin/workspace_trust_cli.py" "$root/usr/bin/workspace_audit_cli.py"
    ln -s workspace_client.py "$root/usr/bin/nerfs-client"
    ln -s workspace_session.py "$root/usr/bin/nerfs-session"
    ln -s workspace_trust_cli.py "$root/usr/bin/nerfs-trust"
    ln -s workspace_audit_cli.py "$root/usr/bin/nerfs-audit"
    for library in workspace scope nodes audit origin access; do
        install -m755 "$binaries/../libexec/nerfs/libnerfs-$library.so" "$root/usr/bin/libnerfs-$library.so"
    done
    ln -s workspace_broker.py "$root/usr/bin/nerfs-broker"
    chmod 755 "$root/usr/bin/workspace_broker.py"
    install -m644 fuse/smoke_record_mount.py fuse/smoke_broker.py fuse/smoke_nodes_mount.py fuse/smoke_origin_session.py fuse/smoke_process.py "$root/usr/bin/"
    chmod 1777 "$root/tmp"
    stdlib=$(python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
    mkdir -p "$root$stdlib"
    tar -C "$stdlib" --exclude=site-packages --exclude=__pycache__ --exclude='config-*' -cf "$work/python.tar" .
    tar -C "$root$stdlib" -xf "$work/python.tar"
    python3 -m compileall -q -j 2 "$root$stdlib"
    for extension in _sqlite3 _socket _json _struct select math _posixsubprocess fcntl _ctypes _hashlib _sha1 _sha2 _blake2; do
        for library in "$stdlib"/lib-dynload/"$extension".*.so; do
            if [ -f "$library" ]; then
                copy_runtime "$library" .extension
            fi
        done
    done
    rm -f "$root/usr/bin/.extension"
    printf 'root:x:0:0:root:/:/bin/sh\nworkspace:x:1:1:workspace:/:/bin/sh\n' > "$root/etc/passwd"
    printf 'root:x:0:\nworkspace:x:1:\n' > "$root/etc/group"
    touch "$root/etc/nerfs-workspace-smoke"
}
if [ "$workspace" -eq 1 ]; then stage_workspace; fi
if [ "${NERFS_VM_NATIVE_ONLY:-0}" = 1 ]; then
    test -x "$root/usr/bin/nerfs-native-mount"
    touch "$root/etc/nerfs-native-only"
fi
if [ "${NERFS_VM_BENCHMARK:-0}" = 1 ]; then
    test -f "$root/usr/bin/benchmark_native.py"
fi

(cd "$root" && find . -print0 | cpio --null -o --format=newc --owner=0:0 --quiet) > "$work/initramfs"
gzip "$work/initramfs"
timeout "${NERFS_VM_TIMEOUT:-480}" qemu-system-x86_64 -accel tcg -cpu max -m 384 -display none -serial stdio \
    -monitor none -nic none -device virtio-rng-pci -no-reboot -kernel "$kernel" \
    -initrd "$work/initramfs.gz" -append 'console=ttyS0 quiet random.trust_cpu=on rdinit=/init' \
    > "$work/serial" 2>&1 || { cat "$work/serial"; exit 1; }
cat "$work/serial"
tr -d '\r' < "$work/serial" > "$work/serial-normalized"
grep -qx NERFS_VM_PASSED "$work/serial-normalized"
if grep -Eq 'NERFS_VM_FAILED|Kernel panic' "$work/serial-normalized"; then
    exit 1
fi
