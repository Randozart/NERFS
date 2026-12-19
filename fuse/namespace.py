# SPDX-License-Identifier: GPL-2.0-only
"""Exercise fresh kernel requests relative to held mirror descriptors."""

import os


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


def prepare(stack, root):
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
    return checks
