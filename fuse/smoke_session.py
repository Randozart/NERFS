# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed Absinthe launcher and its disposable mount."""

import os
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def receive(output, marker):
    """Wait for a complete line containing the expected marker."""
    markers = marker if isinstance(marker, tuple) else (marker,)
    deadline = time.monotonic() + 15
    with selectors.DefaultSelector() as selector:
        selector.register(output, selectors.EVENT_READ)
        while selector.select(timeout=max(0, deadline - time.monotonic())):
            line = output.readline()
            if not line:
                break
            if any(item in line for item in markers):
                return line
    raise RuntimeError(f"session did not print {marker!r}")


def exercise(root, cellar):
    """Read from the actual mount and verify detach on leave or EOF."""
    with subprocess.Popen(
        [root / "nerfs-absinthe", "--mount", root / "nerfs-mirror"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
    ) as process:
        try:
            mount = enter_graph(process, cellar)
            if not mount.is_mount() or not (mount / "still/still/ledger").read_text().startswith("Batch 42."):
                raise RuntimeError("session mount did not serve the ledger")
            if cellar:
                leave_graph(process, mount)
            process.stdin.close()
            if process.wait(timeout=15) or mount.exists():
                raise RuntimeError("session did not clean up at EOF")
        finally:
            if not process.stdin.closed:
                process.stdin.close()
            process.wait(timeout=15)


def leave_graph(process, mount):
    """Check that explicit leave detaches before the facade reply."""
    process.stdin.write(b"leave\n")
    receive(process.stdout, b"Users")
    if mount.exists():
        raise RuntimeError("session mount survived leave")


def enter_graph(process, cellar):
    """Drive the selected journey through the installed command."""
    process.stdin.write(b"wsl\ncd glade\nabsh\n")
    if cellar:
        process.stdin.write(b"greet fairy\ntake key\nmash sample\n")
        gate = receive(process.stdout, (b"Free probe", b"The key is warm."))
        if b"Free probe" in gate:
            process.stdin.write(b"ok\n")
        process.stdin.write(b"go north\ngo north\ngo east\nopen door with key\n")
    process.stdin.write(b"pass door\n")
    marker = b"Mounted lab filesystem at "
    line = receive(process.stdout, marker)
    return Path(line.split(marker, 1)[1].strip().decode())


def reject_invalid_start(binary):
    """Reject expired, malformed and future timestamps before mounting."""
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    with tempfile.TemporaryDirectory(prefix="nerfs-clock-") as mount:
        for value in (str(max(0, now - 61_000_000_000)), "bogus", str(now + 600_000_000_000)):
            env = dict(os.environ, NERFS_LAB_STARTED_NS=value)
            result = subprocess.run(
                [binary, "--live", mount], env=env, capture_output=True, timeout=5, check=False,
            )
            if result.returncode != 1 or b"Unable to start an active lab lease" not in result.stderr:
                raise RuntimeError(f"unexpected result for invalid passage time {value!r}")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve(strict=True)
    reject_invalid_start(root / "nerfs-mirror")
    for correct_route in (True, False):
        exercise(root, correct_route)
    print("Both interactive filesystem journeys and cleanup passed.")
