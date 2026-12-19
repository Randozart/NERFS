# SPDX-License-Identifier: GPL-2.0-only
"""Exercise explicit record sync against a real broker and FUSE mount."""

import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from smoke_broker import broker, exchange, require


def is_mounted(target):
    """Check mount tables without traversing an owner-only FUSE mount."""
    needle = str(target)
    return any(line.split()[4] == needle
               for line in Path("/proc/self/mountinfo").read_text().splitlines())


@contextlib.contextmanager
def mounted(state, target, binary):
    """Mount under the workspace UID and detach even on test failure."""
    command = ["setpriv", "--reuid=1", "--regid=1", "--clear-groups"]
    with subprocess.Popen([*command, binary, state / "client.sock", target]) as daemon:
        try:
            deadline = time.monotonic() + 10
            while not is_mounted(target):
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("record mount did not start")
                time.sleep(0.05)
            yield command
        finally:
            stop_mount(command, daemon, target)


def stop_mount(command, daemon, target):
    """Bound teardown even when fusermount reports an error."""
    try:
        if is_mounted(target):
            subprocess.run([*command, "fusermount3", "-u", target], check=True, timeout=10)
        elif daemon.poll() is None:
            daemon.terminate()
        daemon.wait(timeout=10)
    finally:
        if daemon.poll() is None:
            daemon.kill()
            daemon.wait(timeout=5)


def pending(operator, process):
    """Wait for a live fsync to submit its proposal."""
    deadline = time.monotonic() + 10
    while process.poll() is None and time.monotonic() < deadline:
        proposal = exchange(operator, {"command": "inspect"})
        if proposal["request"] is not None:
            return proposal
        time.sleep(0.05)
    raise RuntimeError(f"no pending proposal, writer exit {process.poll()}")


def run_writer(command, record, program):
    """Run one filesystem writer as the workspace UID."""
    return subprocess.Popen([*command, sys.executable, "-B", "-c", program, record])


def staged_write(command, record, operator, approve):
    """Use a regular tool and check the exact proposal before deciding."""
    with subprocess.Popen(
        [*command, "dd", f"of={record}", "conv=fsync", "status=none"],
        stdin=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as writer:
        try:
            writer.stdin.write(b"approved record")
            writer.stdin.close()
            proposal = pending(operator, writer)
            require(proposal["contents"], b"approved record".hex())
            require(read(command, record), b"")
            action = "approve" if approve else "revoke"
            exchange(operator, {"command": action, "request": proposal["request"]})
            status = writer.wait(timeout=10)
            require(status, 0 if approve else 1)
            if not approve and b"Permission denied" not in writer.stderr.read():
                raise RuntimeError("writer did not observe the broker denial")
            receipt = exchange(operator, {"command": "receipt", "operation": proposal["operation"]})
            require(receipt, {"generation": 1 if approve else None})
        finally:
            if writer.poll() is None:
                writer.kill()
                writer.wait(timeout=5)


def read(command, record):
    """Read the fixed record with a fresh handle from the workspace account."""
    return subprocess.check_output([*command, "cat", record], timeout=10)


def discarded_write(command, record):
    """Check that the kernel reports dirty close and no data persists."""
    program = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.pwrite(fd, b'ghost', 3)
try:
    os.close(fd)
except OSError as error:
    sys.exit(0 if error.errno == errno.EIO else 1)
sys.exit(1)
"""
    with run_writer(command, record, program) as writer:
        require(writer.wait(timeout=10), 0)
    require(read(command, record), b"")


STALE_WRITER = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY)
print("ready", flush=True)
sys.stdin.readline()
os.pwrite(fd, b"stale", 0)
try:
    os.fsync(fd)
except OSError as error:
    os._exit(0 if error.errno == errno.ESTALE else 2)
os._exit(1)
"""


def concurrent_update(command, record, operator):
    """Prove an old handle cannot overwrite a committed newer generation."""
    with subprocess.Popen([*command, sys.executable, "-B", "-c", STALE_WRITER, record],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as writer:
        try:
            require(writer.stdout.readline(), b"ready\n")
            staged_write(command, record, operator, True)
            writer.stdin.write(b"commit\n")
            writer.stdin.flush()
            proposal = pending(operator, writer)
            require(proposal["expected"], 0)
            exchange(operator, {"command": "approve", "request": proposal["request"]})
            require(writer.wait(timeout=10), 0)
            require(exchange(operator, {"command": "receipt", "operation": proposal["operation"]}),
                    {"generation": None})
        finally:
            if writer.poll() is None:
                writer.kill()
                writer.wait(timeout=5)


def expired_proposal(command, record, operator):
    """Wait out a real pending approval deadline on an fsync."""
    program = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.write(fd, b"discard me")
try:
    os.fsync(fd)
except OSError as error:
    os._exit(0 if error.errno in (errno.EACCES, errno.ETIMEDOUT) else 2)
os._exit(1)
"""
    with run_writer(command, record, program) as writer:
        try:
            proposal = pending(operator, writer)
            require(writer.wait(timeout=75), 0)
            require(exchange(operator, {"command": "receipt", "operation": proposal["operation"]}),
                    {"generation": None})
        finally:
            if writer.poll() is None:
                writer.kill()
                writer.wait(timeout=5)


BROKER_LOSS_WRITER = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.write(fd, b"uncommitted")
try:
    os.fsync(fd)
except OSError as error:
    os._exit(0 if error.errno == errno.EIO else 2)
os._exit(1)
"""


def check_broker_loss(binaries, state, target):
    """Stop the broker during a pending sync and check persisted state on restart."""
    record = target / "record"
    binary = binaries / "nerfs-workspace-mount"
    with broker(state, binaries / "nerfs-broker", expose_process=True) as controls:
        operator, server = controls
        with (
            mounted(state, target, binary) as command,
            run_writer(command, record, BROKER_LOSS_WRITER) as writer,
        ):
            proposal = pending(operator, writer)
            server.send_signal(signal.SIGINT)
            require(writer.wait(timeout=15), 0)
    with broker(state, binaries / "nerfs-broker") as operator:
        require(exchange(operator, {"command": "receipt", "operation": proposal["operation"]}),
                {"generation": None})
        with mounted(state, target, binary) as command:
            require(read(command, record), b"approved record")


def main(binaries):
    """Run discarded, denied and durable writes, then check a remount."""
    print("Starting broker and workspace accounts", flush=True)
    with tempfile.TemporaryDirectory(prefix="nerfs-record-") as work:
        root = Path(work)
        root.chmod(0o711)
        state, target = root / "state", root / "mount"
        state.mkdir(mode=0o711)
        target.mkdir()
        os.chown(target, 1, 1)
        record = target / "record"
        binary = binaries / "nerfs-workspace-mount"
        with broker(state, binaries / "nerfs-broker") as operator:
            print("Broker listening", flush=True)
            with mounted(state, target, binary) as command:
                print("Workspace mounted", flush=True)
                print("Checking dirty close", flush=True)
                discarded_write(command, record)
                print("Checking denied sync", flush=True)
                staged_write(command, record, operator, False)
                print("Checking expired sync", flush=True)
                expired_proposal(command, record, operator)
                print("Checking durable and stale sync", flush=True)
                concurrent_update(command, record, operator)
            with mounted(state, target, binary) as command:
                print("Workspace mounted", flush=True)
                require(read(command, record), b"approved record")
        print("Checking broker loss and restart", flush=True)
        check_broker_loss(binaries, state, target)
    print("Mounted record approval, denial, expiry, dirty close, conflict, remount and broker loss passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).absolute())
