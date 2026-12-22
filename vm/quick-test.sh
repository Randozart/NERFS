#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

usage() {
    cat <<'EOF'
Usage: sh vm/quick-test.sh [OPTIONS] [KERNEL]

Build the current checkout, create a temporary initramfs, and boot a disposable
QEMU guest to test NERFS.

The default focused mode runs the leased fixtures, graph projections, native
filesystem writes, portals, remount and close-commit checks. No disk image or
network is used.

Options:
  --focused       Run the focused native filesystem checks (default)
  --full          Run the complete broker, node, origin and session checks
  --editor        Include Vim in the focused or full guest
  --benchmark     Include the mounted native benchmark (implies --full)
  --kernel KERNEL Use this kernel instead of auto-detecting one
  -h, --help      Show this help

The kernel may also come from NERFS_VM_KERNEL. Existing NERFS_VM_EDITOR,
NERFS_VM_BENCHMARK, NERFS_VM_TIMEOUT and BUILD_DIR values are respected.
EOF
}

mode=focused
editor=${NERFS_VM_EDITOR:-0}
benchmark=${NERFS_VM_BENCHMARK:-0}
kernel_arg=

while [ "$#" -gt 0 ]; do
    case "$1" in
        --focused) mode=focused ;;
        --full) mode=full ;;
        --editor) editor=1 ;;
        --benchmark) benchmark=1; mode=full ;;
        --kernel)
            shift
            if [ "$#" -eq 0 ]; then
                echo '--kernel requires a path' >&2
                usage >&2
                exit 2
            fi
            kernel_arg=$1
            ;;
        -h|--help) usage; exit 0 ;;
        --)
            shift
            if [ "$#" -gt 1 ]; then
                usage >&2
                exit 2
            fi
            [ "$#" -eq 0 ] || kernel_arg=$1
            break
            ;;
        -*)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [ -n "$kernel_arg" ]; then
                echo 'Only one kernel path may be supplied' >&2
                usage >&2
                exit 2
            fi
            kernel_arg=$1
            ;;
    esac
    shift
done

for tool in make qemu-system-x86_64 cpio gzip realpath; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Missing required command: $tool" >&2
        exit 2
    fi
done

kernel=$kernel_arg
if [ -z "$kernel" ] && [ -n "${NERFS_VM_KERNEL:-}" ]; then
    kernel=$NERFS_VM_KERNEL
fi
if [ -z "$kernel" ]; then
    for candidate in \
        "/usr/lib/modules/$(uname -r)/vmlinuz" \
        "/boot/vmlinuz-$(uname -r)" \
        /boot/vmlinuz
    do
        if [ -r "$candidate" ]; then
            kernel=$candidate
            break
        fi
    done
fi
if [ -z "$kernel" ] || [ ! -r "$kernel" ]; then
    echo 'No readable kernel found. Pass KERNEL or set NERFS_VM_KERNEL.' >&2
    exit 2
fi
kernel=$(realpath -e "$kernel")

repo=$(
    CDPATH=''
    cd -- "$(dirname -- "$0")/.."
    pwd
)
cd "$repo"

stage_root=${NERFS_QUICK_STAGE_ROOT:-}
if [ -z "$stage_root" ]; then
    if [ -d /scratch/briev-builds ] && [ -w /scratch/briev-builds ]; then
        stage_root=/scratch/briev-builds
    else
        stage_root=${TMPDIR:-/tmp}
    fi
fi
stage=$(mktemp -d "$stage_root/nerfs-quick-vm.XXXXXX")
cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT

printf 'Building and staging NERFS...\n'
if ! make install PREFIX=/usr DESTDIR="$stage" >"$stage/install.log" 2>&1; then
    cat "$stage/install.log" >&2
    exit 1
fi

if [ "$mode" = focused ]; then
    export NERFS_VM_NATIVE_ONLY=1
else
    unset NERFS_VM_NATIVE_ONLY
fi
export NERFS_VM_EDITOR="$editor"
export NERFS_VM_BENCHMARK="$benchmark"

printf 'Kernel: %s\n' "$kernel"
printf 'Mode: %s\n' "$mode"
[ "$editor" = 0 ] || printf 'Editor: Vim\n'
[ "$benchmark" = 0 ] || printf 'Benchmark: enabled\n'

TMPDIR="$stage" sh "$repo/vm/smoke.sh" "$kernel" "$stage/usr/bin/nerfs-mirror"
printf '\nQuick VM test passed: NERFS_VM_PASSED\n'
