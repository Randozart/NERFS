# SPDX-License-Identifier: GPL-2.0-only
"""Verify graph aliases, close/sync commits and branch isolation in a Linux guest."""

import errno
import os
import subprocess
import tempfile
from pathlib import Path

from workspace_nodes import (
    CREATE,
    DELETE,
    MKDIR,
    RENAME,
    REPLACE,
    RMDIR,
    Storage,
    Views,
)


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
    check_tree_move(Path("/mnt-graph/work"))
    check_close_commit(Path("/mnt-graph/work"))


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


def check_tree_move(work):
    """Keep the original file handle writable across a cross-directory move."""
    incoming = work / "incoming"
    project = work / "project"
    incoming.mkdir()
    project.mkdir()
    source = incoming / "note"
    target = project / "note"
    with source.open("xb", buffering=0) as writer:
        writer.write(b"before")
        os.fsync(writer.fileno())
        os.replace(source, target)
        assert target.read_bytes() == b"before"
        writer.seek(0)
        writer.write(b"moved!")
        os.fsync(writer.fileno())
    assert target.read_bytes() == b"moved!"
    assert sorted(os.listdir(project)) == ["note"]
    try:
        project.rmdir()
    except OSError as error:
        assert error.errno == errno.ENOTEMPTY
    else:
        raise AssertionError("removed a nonempty directory")
    incoming.rmdir()
    assert Storage("/native.sqlite").snapshot("report") == (2, b"persistent")
    events = Views("/branch.sqlite").commit_events()
    assert [row[2] for row in events[-7:]] == [MKDIR, MKDIR, CREATE, REPLACE, RENAME, REPLACE, RMDIR]
    assert events[-3][4:] == ("incoming/note", "project/note")
    with target.open("r+b", buffering=0) as writer:
        renamed = work / "renamed"
        project.rename(renamed)
        writer.write(b"tree!!")
        os.fsync(writer.fileno())
    assert not project.exists()
    assert (renamed / "note").read_bytes() == b"tree!!"


def check_close_commit(work):
    """Publish plain copies and avoid double commits from duplicate descriptors."""
    payload = b"copied without fsync\n"
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "source"
        source.write_bytes(payload)
        copied = work / "copied"
        subprocess.run(["cp", "--", source, copied], check=True)
    assert copied.read_bytes() == payload

    duplicate = work / "duplicate"
    before = Views("/branch.sqlite").commit_events()
    descriptor = os.open(duplicate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    repeated = os.dup(descriptor)
    try:
        os.write(descriptor, b"duplicate close\n")
        os.close(descriptor)
        os.fsync(repeated)
    finally:
        os.close(repeated)
    assert duplicate.read_bytes() == b"duplicate close\n"
    after = Views("/branch.sqlite").commit_events()
    assert len(after) == len(before) + 2
    assert [row[2] for row in after[len(before):]] == [CREATE, REPLACE]

    conflict = work / "conflict"
    with conflict.open("xb", buffering=0) as writer:
        writer.write(b"base!")
    stale = os.open(conflict, os.O_RDWR)
    newer = os.open(conflict, os.O_RDWR)
    os.pwrite(newer, b"newer", 0)
    os.close(newer)
    os.pwrite(stale, b"stale", 0)
    try:
        os.close(stale)
    except OSError as error:
        assert error.errno == errno.ESTALE
    else:
        raise AssertionError("stale close succeeded")
    assert conflict.read_bytes() == b"newer"


if __name__ == "__main__":
    main()
