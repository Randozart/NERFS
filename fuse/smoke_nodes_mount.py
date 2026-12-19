# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed multi-node broker and FUSE mount as a workspace UID."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from smoke_broker import broker, exchange, peer, require, request


def is_mounted(target):
    """Check mount tables without traversing an owner-only FUSE mount."""
    needle = str(target)
    return any(
        line.split()[4] == needle
        for line in Path("/proc/self/mountinfo").read_text().splitlines()
    )


def wait_socket(path):
    """Wait until a Unix SEQPACKET endpoint accepts connections."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            probe.connect(str(path))
            return
        except OSError:
            time.sleep(0.02)
        finally:
            probe.close()
    raise RuntimeError(f"broker endpoint did not become reachable: {path}")


@contextlib.contextmanager
def mounted(state, target, binary):
    """Mount the nodes adapter under the workspace UID and always detach it."""
    wait_socket(state / "client.sock")
    command = ["setpriv", "--reuid=1", "--regid=1", "--clear-groups"]
    with subprocess.Popen(
        [*command, binary, state / "client.sock", target]
    ) as daemon:
        try:
            deadline = time.monotonic() + 10
            while not is_mounted(target):
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("node mount did not start")
                time.sleep(0.05)
            yield command
        finally:
            stop_mount(command, daemon, target)


def stop_mount(command, daemon, target):
    """Bound teardown even when fusermount reports an error."""
    try:
        if is_mounted(target):
            subprocess.run(
                [*command, "fusermount3", "-u", target], check=True, timeout=10
            )
        elif daemon.poll() is None:
            daemon.terminate()
        daemon.wait(timeout=10)
    finally:
        if daemon.poll() is None:
            daemon.kill()
            daemon.wait(timeout=5)


def approve(operator, proposal):
    """Approve one exact pending proposal and return the broker reply."""
    return exchange(
        operator, {"command": "approve", "request": proposal["request"]}
    )


def pending(operator, process, label, after=None):
    """Wait for one live client to submit a proposal after the prior request."""
    deadline = time.monotonic() + 10
    while process.poll() is None and time.monotonic() < deadline:
        proposal = exchange(operator, {"command": "inspect"})
        if proposal["request"] is not None and proposal["request"] != after:
            return proposal
        time.sleep(0.05)
    detail = ""
    if process.poll() is not None and process.stderr:
        detail = process.stderr.read()
    raise RuntimeError(f"no pending {label} proposal; exit {process.poll()} {detail}")


def require_fields(proposal, **expected):
    """Check operator-visible proposal fields without assuming extra keys."""
    for field, value in expected.items():
        if field not in proposal or proposal[field] != value:
            raise RuntimeError(
                f"expected {field}={value!r}, received {proposal.get(field)!r}"
            )


def client_process(command, program, *arguments):
    """Run one bounded helper program under the workspace UID."""
    return subprocess.Popen(
        [*command, sys.executable, "-B", "-c", program, *map(str, arguments)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def finish_process(process, label):
    """Wait for one helper, surfacing stderr on a nonzero status."""
    output, errors = process.communicate(timeout=15)
    if process.returncode != 0:
        raise RuntimeError(
            f"{label} exited {process.returncode}: {errors or output}"
        )
    return output


def run_client(command, *arguments):
    """Run a short client query and return its raw stdout."""
    program = """
import os, sys
if sys.argv[1] == "read":
    with open(sys.argv[2], "rb") as source:
        sys.stdout.buffer.write(source.read())
else:
    names = sorted(os.listdir(sys.argv[2]))
    sys.stdout.write("".join(name + "\\n" for name in names))
"""
    result = subprocess.run(
        [*command, sys.executable, "-B", "-c", program, *map(str, arguments)],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace"))
    return result.stdout


def approve_pending(operator, process, label, after=None, **fields):
    """Wait for, inspect and approve one exact client proposal."""
    proposal = pending(operator, process, label, after)
    require_fields(proposal, **fields)
    approve(operator, proposal)
    return proposal


CREATE_WRITE_SCRIPT = """
import os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.write(fd, b"alpha")
os.fsync(fd)
os.close(fd)
"""


DIRTY_CLOSE_SCRIPT = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.pwrite(fd, b"ghost", 0)
try:
    os.close(fd)
except OSError as error:
    sys.exit(0 if error.errno == errno.EIO else 1)
sys.exit(1)
"""


DENIED_SYNC_SCRIPT = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.pwrite(fd, b"denied", 0)
try:
    os.fsync(fd)
except OSError as error:
    sys.exit(0 if error.errno == errno.EACCES else 2)
sys.exit(1)
"""


STALE_WRITER_SCRIPT = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY)
print("ready", flush=True)
sys.stdin.readline()
os.pwrite(fd, b"stale", 0)
try:
    os.fsync(fd)
except OSError as error:
    sys.exit(0 if error.errno == errno.ESTALE else 2)
sys.exit(1)
"""


NEWER_WRITER_SCRIPT = """
import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.pwrite(fd, b"newer", 0)
os.fsync(fd)
os.close(fd)
"""


RENAME_SCRIPT = """
import os, sys
os.rename(sys.argv[1], sys.argv[2])
"""


UNLINK_SCRIPT = """
import os, sys
os.unlink(sys.argv[1])
"""


def mount_create_and_write(command, target, operator):
    """Create one node through the mount, write it and verify both receipts."""
    require(run_client(command, "list", target), b"")
    alpha = target / "alpha"
    with client_process(command, CREATE_WRITE_SCRIPT, alpha) as process:
        created = approve_pending(
            operator, process, "create", kind="create", source="alpha", expected=0
        )
        replaced = approve_pending(
            operator, process, "replace", after=created["request"],
            kind="replace", source="alpha", expected=1,
            contents=b"alpha".hex(),
        )
        finish_process(process, "create and write")
    require(run_client(command, "read", alpha), b"alpha")
    require(run_client(command, "list", target), b"alpha\n")
    require(
        exchange(operator, {"command": "node_receipt",
                            "operation": created["operation"]}),
        {"generation": 1},
    )
    require(
        exchange(operator, {"command": "node_receipt",
                            "operation": replaced["operation"]}),
        {"generation": 2},
    )


def mount_dirty_and_denied(command, target, operator):
    """Check discarded dirty closes and a revoked fsync proposal."""
    alpha = target / "alpha"
    with client_process(command, DIRTY_CLOSE_SCRIPT, alpha) as process:
        finish_process(process, "dirty close")
    require(run_client(command, "read", alpha), b"alpha")
    with client_process(command, DENIED_SYNC_SCRIPT, alpha) as process:
        denied = pending(operator, process, "denied sync")
        require_fields(
            denied, kind="replace", source="alpha", expected=2,
            contents=b"denied".hex(),
        )
        exchange(operator, {"command": "revoke", "request": denied["request"]})
        finish_process(process, "denied sync")
    require(run_client(command, "read", alpha), b"alpha")
    require(
        exchange(operator, {"command": "node_receipt",
                            "operation": denied["operation"]}),
        {"generation": None},
    )


def mount_stale_conflict(command, target, operator):
    """Let a newer replace win and require an old handle to see ESTALE."""
    alpha = target / "alpha"
    with client_process(command, STALE_WRITER_SCRIPT, alpha) as stale:
        require(stale.stdout.readline(), "ready\n")
        with client_process(command, NEWER_WRITER_SCRIPT, alpha) as newer:
            approve_pending(
                operator, newer, "newer replace", kind="replace", source="alpha",
                expected=2, contents=b"newer".hex(),
            )
            finish_process(newer, "newer replace")
        require(run_client(command, "read", alpha), b"newer")
        stale.stdin.write("commit\n")
        stale.stdin.flush()
        approve_pending(
            operator, stale, "stale replace", kind="replace", source="alpha",
            expected=2, contents=b"stale".hex(),
        )
        finish_process(stale, "stale replace")
    require(run_client(command, "read", alpha), b"newer")


def mount_rename_and_unlink(command, target, operator):
    """Rename and delete committed nodes through exact broker approvals."""
    alpha, beta = target / "alpha", target / "beta"
    with client_process(command, RENAME_SCRIPT, alpha, beta) as process:
        approve_pending(
            operator, process, "rename", kind="rename", source="alpha",
            target="beta", expected=3, contents="",
        )
        finish_process(process, "rename")
    require(run_client(command, "list", target), b"beta\n")
    require(run_client(command, "read", beta), b"newer")
    with client_process(command, UNLINK_SCRIPT, beta) as process:
        deleted = approve_pending(
            operator, process, "unlink", kind="delete", source="beta",
            expected=4, contents="",
        )
        finish_process(process, "unlink")
    require(run_client(command, "list", target), b"")
    require(
        exchange(operator, {"command": "node_receipt",
                            "operation": deleted["operation"]}),
        {"generation": 0},
    )


def mounted_lifecycle(command, target, operator):
    """Exercise create, write, denial, conflict, rename and unlink on the mount."""
    mount_create_and_write(command, target, operator)
    mount_dirty_and_denied(command, target, operator)
    mount_stale_conflict(command, target, operator)
    mount_rename_and_unlink(command, target, operator)


def rpc_exact(client, operator, proposal_fields, expected_fields, generation):
    """Submit, inspect, approve and commit one exact direct node proposal."""
    reply = request(client, "node_propose", **proposal_fields)
    proposal = exchange(operator, {"command": "inspect"})
    require_fields(proposal, **expected_fields)
    approve(operator, proposal)
    require(
        request(client, "node_commit", request=reply["request"]),
        {"generation": generation},
    )
    return proposal


def rpc_gamma_cycle(client, operator):
    """Exercise RPC create, append, truncate, delete and snapshot replies."""
    rpc_exact(
        client, operator,
        {"kind": "create", "operation": "rpc-create", "source": "gamma",
         "expected": 0, "contents": ""},
        {"kind": "create", "source": "gamma", "expected": 0}, 1,
    )
    rpc_exact(
        client, operator,
        {"kind": "append", "operation": "rpc-append", "source": "gamma",
         "expected": 1, "contents": b"ab".hex()},
        {"kind": "append", "source": "gamma", "expected": 1,
         "contents": b"ab".hex()}, 2,
    )
    require(request(client, "node_snapshot", name="gamma"),
            {"generation": 2, "contents": b"ab".hex()})
    rpc_exact(
        client, operator,
        {"kind": "truncate", "operation": "rpc-truncate", "source": "gamma",
         "expected": 2, "length": 1},
        {"kind": "truncate", "source": "gamma", "expected": 2, "length": 1}, 3,
    )
    require(request(client, "node_snapshot", name="gamma"),
            {"generation": 3, "contents": b"a".hex()})
    rpc_exact(
        client, operator,
        {"kind": "delete", "operation": "rpc-delete", "source": "gamma",
         "expected": 3},
        {"kind": "delete", "source": "gamma", "expected": 3}, 0,
    )
    require(request(client, "node_snapshot", name="gamma"),
            {"error": "not_found"})


def rpc_persist_cycle(client, operator):
    """Create one persistent node and resolve prior durable RPC receipts."""
    rpc_exact(
        client, operator,
        {"kind": "create", "operation": "rpc-persist", "source": "persist",
         "expected": 0, "contents": b"keep".hex()},
        {"kind": "create", "source": "persist", "expected": 0,
         "contents": b"keep".hex()}, 1,
    )
    require(exchange(operator, {"command": "node_receipt",
                                "operation": "rpc-append"}),
            {"generation": 2})
    require(exchange(operator, {"command": "node_receipt",
                                "operation": "rpc-delete"}),
            {"generation": 0})


def rpc_lifecycle(state, operator):
    """Exercise RPC-only mutations on one kernel-authenticated client peer."""
    wait_socket(state / "client.sock")
    with peer(state) as client:
        rpc_gamma_cycle(client, operator)
        rpc_persist_cycle(client, operator)


def verify_remount(state, target, command):
    """Confirm listed and readable nodes survive a fresh broker and mount."""
    require(run_client(command, "read", target / "persist"), b"keep")
    require(run_client(command, "list", target), b"persist\n")
    with peer(state) as client:
        require(
            request(client, "node_list"),
            {"nodes": [{"name": "persist", "generation": 1, "length": 4}]},
        )


def main(binaries):
    """Run mounted and direct-RPC node checks, then verify durable remount."""
    binary = binaries / "nerfs-nodes-mount"
    broker_binary = binaries / "nerfs-broker"
    with tempfile.TemporaryDirectory(prefix="nerfs-nodes-mount-") as work:
        root = Path(work)
        root.chmod(0o711)
        state, target = root / "state", root / "mount"
        state.mkdir(mode=0o711)
        target.mkdir()
        os.chown(target, 1, 1)
        with broker(state, broker_binary) as operator, mounted(state, target, binary) as command:
            mounted_lifecycle(command, target, operator)
            rpc_lifecycle(state, operator)
        with broker(state, broker_binary) as operator, mounted(state, target, binary) as command:
            verify_remount(state, target, command)
    print("Mounted node approval, denial, conflict, rename, unlink and RPC passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).absolute())
