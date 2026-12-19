# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed multi-node synthetic storage console."""

import subprocess
import sys
import tempfile
from pathlib import Path


def run(command, *arguments, expect=None):
    """Run one console command and optionally require exact stdout."""
    result = subprocess.run(
        [command, *map(str, arguments)], capture_output=True, timeout=10, check=False
    )
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace"))
    if expect is not None and result.stdout != expect:
        raise RuntimeError(f"unexpected output {result.stdout!r}")
    return result.stdout


def main(binary):
    """Exercise create, read, list, replace, append, rename, delete and receipts."""
    command = str(Path(binary).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="nerfs-nodes-") as work:
        root = Path(work)
        database = root / "nodes.sqlite"
        first = root / "first"
        second = root / "second"
        first.write_bytes(b"alpha")
        second.write_bytes(b"beta")
        run(command, database, "init")
        run(command, database, "create", "create-alpha", "alpha", first,
            expect=b"Result generation 1.\n")
        run(command, database, "cat", "alpha", expect=b"alpha")
        run(command, database, "replace", "replace-alpha", "alpha", 1, second,
            expect=b"Result generation 2.\n")
        run(command, database, "append", "append-alpha", "alpha", 2, first,
            expect=b"Result generation 3.\n")
        run(command, database, "cat", "alpha", expect=b"betaalpha")
        run(command, database, "rename", "rename-alpha", "alpha", 3, "renamed",
            expect=b"Result generation 4.\n")
        listing = run(command, database, "list")
        if listing != b"renamed\t4\t9\n":
            raise RuntimeError(f"unexpected listing {listing!r}")
        run(command, database, "delete", "delete-renamed", "renamed", 4,
            expect=b"Result generation 0.\n")
        run(command, database, "receipt", "append-alpha",
            expect=b"Result generation 3.\n")
    print("Multi-node synthetic storage console checks passed.")


if __name__ == "__main__":
    main(sys.argv[1])
