# SPDX-License-Identifier: GPL-2.0-only
"""Exercise fresh kernel requests relative to held mirror descriptors."""

import os
import stat


def hold(stack, path, flags):
    """Keep a descriptor open through the test, including failure cleanup."""
    fd = os.open(path, flags)
    stack.callback(os.close, fd)
    return fd


def open_directory(path):
    """Check opendir independently of the first readdir request."""
    os.close(os.open(path, os.O_RDONLY | os.O_DIRECTORY))


def read_ledger(inner):
    """Follow the relative link from an already open directory."""
    fd = os.open("still/ledger", os.O_RDONLY, dir_fd=inner)
    try:
        return os.read(fd, 1)
    finally:
        os.close(fd)


def metadata(root, outer, inner, link, files):
    """Check object types before closure and repeat each syscall afterwards."""
    checks = [
        (lambda: os.fstat(inner), stat.S_IFDIR),
        (lambda: os.fstat(link), stat.S_IFLNK),
        (lambda: os.stat("ledger", dir_fd=outer), stat.S_IFREG),
        (lambda: os.stat("recipe", dir_fd=inner), stat.S_IFREG),
        (lambda: os.stat("still", dir_fd=inner, follow_symlinks=False), stat.S_IFLNK),
        (lambda: os.stat("still", dir_fd=inner), stat.S_IFDIR),
        (lambda: os.stat("still/ledger", dir_fd=inner), stat.S_IFREG),
        (lambda: (root / "still/still").lstat(), stat.S_IFLNK),
        (lambda: (root / "ledger").stat(), stat.S_IFREG),
    ]
    checks.extend((lambda fd=fd: os.fstat(fd), stat.S_IFREG) for fd in files)
    for operation, expected in checks:
        if stat.S_IFMT(operation().st_mode) != expected:
            raise RuntimeError("incorrect metadata type before cutoff")
    return [operation for operation, _ in checks]


def check_root(root, outer):
    """Keep cleanup metadata available on both the path and held descriptor."""
    if not os.path.samestat(root.stat(), os.fstat(outer)):
        raise RuntimeError("mount root identity changed")


def prepare(stack, root, files):
    """Use the same operations for positive controls and post-cutoff denials."""
    outer = hold(stack, root, os.O_RDONLY | os.O_DIRECTORY)
    inner = hold(stack, root / "still", os.O_RDONLY | os.O_DIRECTORY)
    link = hold(stack, root / "still/still", os.O_PATH | os.O_NOFOLLOW)
    checks = [
        (lambda: sorted(os.listdir(outer)), ["ledger", "still"]),
        (lambda: sorted(os.listdir(inner)), ["recipe", "still"]),
        (lambda: os.readlink("", dir_fd=link), ".."),
        (lambda: os.readlink("still", dir_fd=inner), ".."),
        (lambda: os.readlink(root / "still/still"), ".."),
        (lambda: read_ledger(inner), b"B"),
        (lambda: (root / "still/still/ledger").read_bytes()[:1], b"B"),
        (lambda: open_directory(root / "still"), None),
        (lambda: open_directory(root), None),
    ]
    for operation, expected in checks:
        if operation() != expected:
            raise RuntimeError(f"unexpected namespace result, expected {expected}")
    check_root(root, outer)
    operations = [operation for operation, _ in checks]
    operations.extend(metadata(root, outer, inner, link, files))
    return operations, outer
