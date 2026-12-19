# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed workspace console through a disposable terminal."""

import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def wait_prompt(fd):
    """Bound the wait for the operator prompt."""
    deadline = time.monotonic() + 10
    output = b""
    while select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
        output += os.read(fd, 4096)
        if b"Type replace to approve" in output:
            return
    raise RuntimeError(f"workspace approval prompt missing from {output!r}")


def decide(command, answer):
    """Supply one decision on the child's actual controlling terminal."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    try:
        wait_prompt(fd)
        os.write(fd, answer + b"\n")
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    except BaseException:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        raise
    finally:
        os.close(fd)


def main(binary):
    """Decline, approve and resolve one record replacement."""
    with tempfile.TemporaryDirectory(prefix="nerfs-workspace-") as work:
        root = Path(work)
        source = root / "input"
        source.write_bytes(b"synthetic test")
        command = [binary, root / "record.sqlite"]
        subprocess.run([*command, "init"], check=True, timeout=10)
        operation = [*command, "replace", "sample", "0", source]
        if decide(operation, b"decline") != 1:
            raise RuntimeError("operator denial did not stop the write")
        if decide(operation, b"replace") != 0:
            raise RuntimeError("approved record was not committed")
        result = subprocess.check_output([*command, "receipt", "sample"], timeout=10)
        if result != b"Committed generation 1.\n":
            raise RuntimeError("committed receipt was not recovered")
    print("Workspace approval, denial and durable receipt checks passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
