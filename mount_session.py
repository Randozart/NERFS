# SPDX-License-Identifier: GPL-2.0-only
"""Manage the disposable FUSE mount owned by an interactive lab session."""

import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path


class LabMount:
    """Own one daemon and its temporary directory for the life of a passage."""

    def __init__(self, binary):
        """Keep the caller's executable selection outside the ritual parser."""
        self.binary = binary
        self.root = None
        self.process = None

    def start(self, cellar, started_ns):
        """Wait for a mounted graph before reporting its path."""
        self.root = Path(tempfile.mkdtemp(prefix="nerfs-session-"))
        options = "--lab-cellar" if cellar else "--live"
        env = dict(os.environ, NERFS_LAB_STARTED_NS=str(started_ns))
        self.process = subprocess.Popen([self.binary, options, self.root], env=env)
        deadline = time.monotonic() + 10
        while not self.root.is_mount():
            if self.process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("NERFS mount did not start")
            time.sleep(0.05)
        return self.root

    def close(self):
        """Withdraw access, detach the mount and reap its foreground daemon."""
        if self.root is None:
            return
        if self.process is not None and self.process.poll() is None:
            self.process.send_signal(signal.SIGUSR1 if self.root.is_mount() else signal.SIGTERM)
        if self.root.is_mount():
            subprocess.run(["fusermount3", "-uz", str(self.root)], check=True, timeout=10)
        if self.process is not None:
            self.process.wait(timeout=10)
        self.root.rmdir()
        self.root = self.process = None
