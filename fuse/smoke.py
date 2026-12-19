# SPDX-License-Identifier: GPL-2.0-only
"""Exercise a staged NERFS mirror in a fresh temporary mountpoint."""

import errno
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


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


def main():
    """Mount only the test process's mirror and detach it even on failure."""
    binary = Path(sys.argv[1]).resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix="nerfs-mount-"))
    process = subprocess.Popen([binary, root], cwd=root.parent)
    try:
        deadline = time.monotonic() + 15
        while not root.is_mount():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("mirror did not mount")
            time.sleep(0.05)
        check_view(root)
    finally:
        if root.is_mount():
            subprocess.run(["fusermount3", "-u", str(root)], check=True, timeout=15)
        elif process.poll() is None:
            process.terminate()
        process.wait(timeout=15)
        root.rmdir()
    print("Mirror read, loop, write refusal and unmount passed.")


if __name__ == "__main__":
    main()
