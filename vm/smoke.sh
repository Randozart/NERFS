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

work=$(mktemp -d "${TMPDIR:-/tmp}/nerfs-vm.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/usr/bin" "$root/proc" "$root/dev" "$root/mnt" "$root/etc"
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
        install -Dm755 "$library" "$root$library"
    done < "$work/libraries"
}

ln -s usr/bin "$root/bin"
for name in sh mount grep cat sleep fusermount3; do
    copy_runtime "$(command -v "$name")" "$name"
done
copy_runtime "$mirror" nerfs-mirror

(cd "$root" && find . -print0 | cpio --null -o --format=newc --quiet) > "$work/initramfs"
gzip "$work/initramfs"
timeout 90 qemu-system-x86_64 -accel tcg -m 256 -display none -serial stdio \
    -monitor none -nic none -no-reboot -kernel "$kernel" \
    -initrd "$work/initramfs.gz" -append 'console=ttyS0 quiet rdinit=/init' \
    > "$work/serial" 2>&1 || { cat "$work/serial"; exit 1; }
cat "$work/serial"
tr -d '\r' < "$work/serial" > "$work/serial-normalized"
grep -qx NERFS_VM_PASSED "$work/serial-normalized"
if grep -Eq 'NERFS_VM_FAILED|Kernel panic' "$work/serial-normalized"; then
    exit 1
fi
