# SPDX-License-Identifier: GPL-2.0-only
"""Exercise a staged NERFS mirror in a fresh temporary mountpoint."""

import errno
import os
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import mappings
import namespace


def check_view(root):
    """Check graph geometry, byte ranges, mount flags and write refusal."""
    if sorted(os.listdir(root)) != ["ledger", "still"]:
        raise RuntimeError("unexpected mirror entries")
    if not os.statvfs(root).f_flag & os.ST_RDONLY:
        raise RuntimeError("mount is writable")
    ledger = root / "ledger"
    if not ledger.samefile(root / "still/still/ledger"):
        raise RuntimeError("second still failed to return to the root")
    if not (root / "still/recipe").read_text().startswith("Anise,"):
        raise RuntimeError("wrong recipe")
    with ledger.open("rb") as stream:
        stream.seek(6)
        if stream.read(2) != b"42":
            raise RuntimeError("incorrect offset")
    check_write_refusal(ledger)


def check_write_refusal(ledger):
    """Opening for append must fail without writing a byte."""
    try:
        with ledger.open("ab"):
            raise RuntimeError("append accepted")
    except OSError as error:
        if error.errno not in (errno.EROFS, errno.EACCES):
            raise


def denied(operation):
    """Fail if a closed mount releases data or accepts a fresh open."""
    try:
        operation()
    except OSError as error:
        if error.errno == errno.EACCES:
            return
        raise
    raise RuntimeError("closed session still permits access")


def check_closure(root, process, mode):
    """Hold two descriptions and a duplicate through real expiry or withdrawal."""
    with (
        (root / "ledger").open("rb", buffering=0) as first,
        (root / "still/recipe").open("rb", buffering=0) as second,
        ExitStack() as stack,
        os.fdopen(os.dup(first.fileno()), "rb", buffering=0) as duplicate,
    ):
        if first.read(1) != b"B" or second.read(1) != b"A":
            raise RuntimeError("initial read failed")
        files = (first.fileno(), duplicate.fileno(), second.fileno())
        checks, outer = namespace.prepare(stack, root, files)
        probes = mappings.prepare(stack, first, second)
        if mode == "static":
            mappings.inspect(stack, probes, first, second, False)
            return
        if mode == "expire":
            time.sleep(60.1)
        else:
            process.send_signal(signal.SIGUSR1)
            time.sleep(0.1)
        denied(lambda: os.pread(first.fileno(), 1, 0))
        denied(lambda: os.pread(duplicate.fileno(), 1, 6))
        denied(lambda: second.read(1))
        denied(lambda: (root / "ledger").read_bytes())
        denied(lambda: os.listdir(root))
        for operation in checks:
            denied(operation)
        namespace.check_root(root, outer)
        mappings.inspect(stack, probes, first, second, True)


def await_mount(root, process):
    """Require a running daemon and a visible FUSE mount."""
    deadline = time.monotonic() + 15
    while not root.is_mount():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("mirror did not mount")
        time.sleep(0.05)


def main():
    """Mount only the test process's mirror and detach it even on failure."""
    binary = Path(sys.argv[1]).resolve(strict=True)
    scenario = sys.argv[2] if len(sys.argv) > 2 else "static"
    cellar = scenario.startswith("cellar-")
    mode = scenario.removeprefix("cellar-")
    if scenario not in ("static", "expire", "revoke", "cellar-expire", "cellar-revoke"):
        raise ValueError("use static, expire, revoke, cellar-expire or cellar-revoke")
    options = [] if mode == "static" else ["--lab-cellar" if cellar else "--live"]
    root = Path(tempfile.mkdtemp(prefix="nerfs-mount-"))
    process = subprocess.Popen([binary, *options, root], cwd=root.parent)
    try:
        await_mount(root, process)
        check_view(root)
        check_closure(root, process, mode)
    finally:
        if root.is_mount():
            subprocess.run(["fusermount3", "-u", str(root)], check=True, timeout=15)
        elif process.poll() is None:
            process.terminate()
        process.wait(timeout=15)
        root.rmdir()
    print(f"{scenario} filesystem checks and unmount passed.")


if __name__ == "__main__":
    main()
