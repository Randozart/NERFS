# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the broker inside a Linux user namespace with mapped UIDs."""

import json
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from smoke_process import describe_process


def exchange(conn, fields):
    """Send and receive one request on a connected Unix socket."""
    conn.send(json.dumps(fields).encode())
    return json.loads(conn.recv(16384))


def connect(path):
    """Connect to a broker endpoint with bounded operations."""
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    conn.settimeout(4)
    try:
        conn.connect(str(path))
    except OSError:
        conn.close()
        raise
    return conn


def ready(path, process):
    """Wait for startup without hiding an early broker failure."""
    deadline = time.monotonic() + 60
    last_error = None
    while process.poll() is None and time.monotonic() < deadline:
        try:
            return connect(path)
        except OSError as error:
            last_error = error
            time.sleep(0.02)
    raise RuntimeError(
        f"broker readiness failed for {path.name}, exit status {process.poll()}; "
        f"{describe_process(process.pid)}"
    ) from last_error


@contextmanager
def broker(path, binary, *, expose_process=False, extra_args=()):
    """Run the installed broker with no pre-existing approval."""
    command = [binary, path, "--client-uid", "1", *extra_args]
    with subprocess.Popen(command) as process:
        try:
            with ready(path / "operator.sock", process) as conn:
                yield (conn, process) if expose_process else conn
        finally:
            failure_pending = sys.exc_info()[0] is not None
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                status = process.wait(timeout=20)
            except subprocess.TimeoutExpired as error:
                details = describe_process(process.pid)
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    details += "; still present after SIGKILL"
                if not failure_pending:
                    raise RuntimeError(f"broker shutdown timed out; {details}") from error
                print(f"Broker cleanup timed out; {details}", file=sys.stderr)
            else:
                if status and not failure_pending:
                    raise RuntimeError("broker did not shut down cleanly")


@contextmanager
def peer(path, uid=1, endpoint="client"):
    """Use a separate process with a mapped non-operator UID."""
    command = [
        "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
        sys.executable, "-B", __file__, "--relay", str(path / f"{endpoint}.sock"),
    ]
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            yield process
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def request(process, command, **fields):
    """Forward one packet through the test account's connection."""
    process.stdin.write(json.dumps(dict(command=command, **fields)) + "\n")
    process.stdin.flush()
    return json.loads(process.stdout.readline())


def relay(path):
    """Relay packets as the selected test account."""
    first = sys.stdin.readline()
    try:
        with connect(path) as conn:
            print(json.dumps(exchange(conn, json.loads(first))), flush=True)
            for line in sys.stdin:
                print(json.dumps(exchange(conn, json.loads(line))), flush=True)
    except (OSError, ValueError):
        print('{"error":"unreachable"}', flush=True)


def require(actual, expected):
    """Show unexpected wire responses regardless of assertion settings."""
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, received {actual!r}")


def propose(client, operation, expected):
    """Submit one fixed payload and return its request number."""
    return request(client, "propose", operation=operation, expected=expected,
                   contents=b"synthetic".hex())["request"]


def approve(operator, number):
    """Approve a specific inspected request and return its deadline."""
    return exchange(operator, {"command": "approve", "request": number})["deadline_ns"]


def verify_commit(path, operator):
    """Check that the operator authorizes only the submitting connection."""
    with peer(path) as client, peer(path) as other:
        number = propose(client, "initial", 0)
        denied = {"error": "denied"}
        require(request(client, "commit", request=number), denied)
        require(request(client, "approve", request=number), denied)
        require(request(client, "receipt", operation="initial"), denied)
        inspected = exchange(operator, {"command": "inspect"})
        require((inspected["request"], inspected["operation"], inspected["contents"]),
                (number, "initial", b"synthetic".hex()))
        approve(operator, number)
        require(request(other, "commit", request=number), denied)
        require(request(client, "commit", request=number), {"generation": 1})
        require(request(client, "commit", request=number), denied)


def verify_revocation(path, operator):
    """Test explicit withdrawal and closing the approved connection."""
    with peer(path) as client:
        number = propose(client, "cancel", 1)
        approve(operator, number)
        require(exchange(operator, {"command": "revoke", "request": number}), {})
        require(request(client, "commit", request=number), {"error": "denied"})
        approve(operator, propose(client, "disconnect", 1))
    with peer(path) as client:
        deadline = time.monotonic() + 4
        while exchange(operator, {"command": "inspect"}) != {"request": None}:
            if time.monotonic() >= deadline:
                raise RuntimeError("disconnected grant survived")
            time.sleep(0.02)



def verify_operator_disconnect(path):
    """Keep the client open while its approving connection disappears."""
    with peer(path) as client:
        number = propose(client, "operator-closed", 1)
        with connect(path / "operator.sock") as second:
            approve(second, number)
        require(request(client, "commit", request=number), {"error": "denied"})


def verify_expiry(path, operator):
    """Wait for the actual boot-clock deadline while both peers stay open."""
    with peer(path) as client:
        number = propose(client, "expired", 1)
        deadline = approve(operator, number)
        while time.clock_gettime_ns(time.CLOCK_BOOTTIME) < deadline:
            time.sleep(0.1)
        require(request(client, "commit", request=number), {"error": "denied"})
        require(exchange(operator, {"command": "receipt", "operation": "expired"}),
                {"generation": None})


def verify_accounts(path):
    """Check operator endpoint access and an unconfigured Linux peer."""
    with peer(path, endpoint="operator") as wrong:
        require(request(wrong, "inspect"), {"error": "unreachable"})
    with peer(path, uid=2) as wrong:
        require(request(wrong, "inspect"), {"error": "unreachable"})


def verify_installed_client(path, binary, operator):
    """Commit through the installed entry point as the mapped client UID."""
    source = path / "sample"
    source.write_bytes(b"installed client")
    source.chmod(0o644)
    command = ["setpriv", "--reuid=1", "--regid=1", "--clear-groups",
               binary.with_name("nerfs-client"), path, "installed", "1", source]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as client:
        try:
            if not select.select([client.stdout], [], [], 5)[0]:
                raise RuntimeError("installed client did not propose")
            line = client.stdout.readline().strip()
            if not line.startswith("Submitted request "):
                raise RuntimeError(f"unexpected client output: {line}")
            proposed = exchange(operator, {"command": "inspect"})
            require(proposed["contents"], b"installed client".hex())
            approve(operator, proposed["request"])
            output, _ = client.communicate("commit\n", timeout=10)
            require(client.returncode, 0)
            if "Committed generation 2." not in output:
                raise RuntimeError(output)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait(timeout=5)
    require(exchange(operator, {"command": "receipt", "operation": "installed"}),
            {"generation": 2})


def verify_repeated_sigint(path, binary):
    """Require two back-to-back interrupts to leave a clean exit status."""
    with subprocess.Popen([binary, path, "--client-uid", "1"]) as process:
        with ready(path / "operator.sock", process) as conn:
            conn.close()
        process.send_signal(signal.SIGINT)
        process.send_signal(signal.SIGINT)
        if process.wait(timeout=20) != 0:
            raise RuntimeError("repeated interrupt did not exit cleanly")
        for endpoint in ("operator.sock", "client.sock"):
            if (path / endpoint).exists():
                raise RuntimeError(f"repeated interrupt left {endpoint}")


def verify_scoped_scope(path, binary):
    """Exercise launcher prefix scope and durable audit through the CLI."""
    audit_path = path / "audit.jsonl"
    scoped_args = (
        "--workspace", "ws-smoke",
        "--allow-operation", "rec:",
        "--scope-prefix",
        "--scope-uses", "2",
        "--scope-ttl", "60",
        "--audit-log", str(audit_path),
    )
    with broker(path, binary, extra_args=scoped_args) as operator, peer(path) as client:
        generation = request(client, "snapshot")["generation"]
        require(request(client, "propose", operation="wrong:op",
                        expected=generation, contents=b"synthetic".hex()),
                {"error": "denied"})
        first = propose(client, "rec:one", generation)
        approve(operator, first)
        require(request(client, "commit", request=first),
                {"generation": generation + 1})
        second = propose(client, "rec:two", generation + 1)
        approve(operator, second)
        require(request(client, "commit", request=second),
                {"generation": generation + 2})
        require(request(client, "propose", operation="rec:three",
                        expected=generation + 2, contents=b"synthetic".hex()),
                {"error": "denied"})
        inspected = exchange(operator, {"command": "inspect"})
        require(inspected["workspace"], "ws-smoke")
        require(inspected["scope_remaining"], 0)
    if stat.S_IMODE(audit_path.stat().st_mode) != 0o600:
        raise RuntimeError("audit log is not owner-only mode 0600")
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    events = [record["event"] for record in records]
    for event in ("propose", "approve", "commit", "deny"):
        if event not in events:
            raise RuntimeError(f"missing audit event {event}")
    if not all(record.get("workspace_id") == "ws-smoke" for record in records):
        raise RuntimeError("audit workspace identity missing")
    if any({"contents", "payload", "key", "password", "secret"} & set(record)
           for record in records):
        raise RuntimeError("audit log contains a forbidden field")


def main(binary):
    """Keep disposable state and both broker lifetimes inside the test."""
    with tempfile.TemporaryDirectory(prefix="nerfs-broker-") as work:
        path = Path(work)
        path.chmod(0o711)
        with peer(path) as former:
            with broker(path, binary) as operator:
                verify_accounts(path)
                verify_commit(path, operator)
                verify_revocation(path, operator)
                verify_operator_disconnect(path)
                if "--expiry" in sys.argv:
                    verify_expiry(path, operator)
                number = propose(former, "restart", 1)
                approve(operator, number)
            require(request(former, "commit", request=number), {"error": "unreachable"})
        with broker(path, binary) as operator:
            require(exchange(operator, {"command": "inspect"}), {"request": None})
            require(exchange(operator, {"command": "receipt", "operation": "initial"}),
                    {"generation": 1})
            require(exchange(operator, {"command": "receipt", "operation": "restart"}),
                    {"generation": None})
            verify_installed_client(path, binary, operator)
        verify_repeated_sigint(path, binary)
        verify_scoped_scope(path, binary)
    print("Broker kernel peer identity, approval, revocation, disconnect and restart passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--relay":
        relay(Path(sys.argv[2]))
    else:
        main(Path(sys.argv[1]).absolute())
