# SPDX-License-Identifier: GPL-2.0-only
"""Capture process state before a guest timeout destroys the evidence."""

from pathlib import Path


def describe_process(pid):
    """Return bounded Linux process state for diagnostics, even if it exited."""
    root = Path("/proc") / str(pid)
    fields = []
    for name in ("wchan", "syscall", "stat"):
        try:
            value = (root / name).read_text().strip()[:512]
        except OSError as error:
            value = error.strerror
        fields.append(f"{name}={value}")
    return f"pid={pid} " + " ".join(fields)
