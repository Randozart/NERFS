# SPDX-License-Identifier: GPL-2.0-only
"""Verify graph aliases, native fsync and branch isolation in a Linux guest."""

import errno
import os
from pathlib import Path

from workspace_nodes import CREATE, DELETE, RENAME, REPLACE, Storage, Views


def expect_stale(fd):
    """Require a conflicting graph writer to fail sync and close."""
    for action in (os.fsync, os.close):
        try:
            action(fd)
        except OSError as error:
            if error.errno == errno.ESTALE:
                continue
            raise
        raise AssertionError("stale writer succeeded")


def check_aliases(mount):
    """Uncommitted bytes stay private and a competing writer becomes stale."""
    original = mount / "hall" / "report"
    alias = mount / "alias"
    assert original.stat().st_ino == alias.stat().st_ino
    assert (mount / "label").read_bytes() == b"synthetic"
    stale = os.open(alias, os.O_RDWR)
    with original.open("r+b", buffering=0) as writer:
        writer.write(b"after!")
        assert alias.read_bytes() == b"before"
        os.fsync(writer.fileno())
        assert alias.read_bytes() == b"after!"
        writer.truncate(5)
        os.fsync(writer.fileno())
    os.write(stale, b"stale!")
    expect_stale(stale)
    assert alias.read_bytes() == b"after"


def main():
    """Check durable bytes and exactly one event per successful fsync."""
    check_aliases(Path("/mnt-graph"))
    assert Storage("/native.sqlite").snapshot("report") == (2, b"persistent")
    assert Storage("/branch.sqlite").snapshot("report") == (4, b"after")
    events = Views("/branch.sqlite").commit_events()
    assert [(row[2], row[3], row[4]) for row in events] == [
        (REPLACE, 3, "report"), (REPLACE, 4, "report")
    ]
    check_editor_save(Path("/mnt-graph"))


def check_editor_save(mount):
    """Write, sync and atomically replace an existing branch file."""
    directory = mount / "work"
    original = directory / "report"
    temporary = directory / ".report.tmp"
    assert sorted(os.listdir(directory)) == ["report"]
    stale = os.open(original, os.O_RDWR)
    with temporary.open("xb", buffering=0) as writer:
        writer.write(b"editor save")
        os.fsync(writer.fileno())
    assert original.read_bytes() == b"after"
    os.replace(temporary, original)
    assert sorted(os.listdir(directory)) == ["report"]
    assert original.read_bytes() == b"editor save"
    assert os.read(stale, 20) == b"after"
    os.pwrite(stale, b"stale", 0)
    expect_stale(stale)
    assert (mount / "label").read_bytes() == b"synthetic"
    try:
        os.replace(original, mount / "label")
    except OSError as error:
        assert error.errno in {errno.EXDEV, errno.EACCES, errno.EPERM}
    else:
        raise AssertionError("replaced a synthetic entry")
    original.unlink()
    assert not list(directory.iterdir())
    assert Storage("/native.sqlite").snapshot("report") == (2, b"persistent")
    events = Views("/branch.sqlite").commit_events()
    assert [row[2] for row in events] == [REPLACE, REPLACE, CREATE, REPLACE, RENAME, DELETE]


if __name__ == "__main__":
    main()
