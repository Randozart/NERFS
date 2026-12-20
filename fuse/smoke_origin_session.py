# SPDX-License-Identifier: GPL-2.0-only
"""Exercise challenge-origin sessions, capability binding and seccomp isolation."""

import os
import platform
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from smoke_process import describe_process

import workspace_audit as audit
import workspace_origin as origin
import workspace_seccomp as seccomp
import workspace_trust as trust

CHILD = r"""
import ctypes
import errno
import json
import os
import socket
import sys
from pathlib import Path

work = Path(sys.argv[1])
state = Path(sys.argv[2])
ptrace_number = int(sys.argv[3])
if os.getuid() != 1 or os.getgid() != 1:
    raise SystemExit("unexpected child identity")
if os.environ.get("HOME") != str(work):
    raise SystemExit("unexpected HOME")
if os.environ.get("TMPDIR") != str(work / ".tmp"):
    raise SystemExit("unexpected TMPDIR")
if os.environ.get("USER") != "workspace":
    raise SystemExit("unexpected USER")
if "NERFS_SECRET" in os.environ or "LD_PRELOAD" in os.environ:
    raise SystemExit("host environment leaked")
limits = Path("/proc/self/limits").read_text()
for label in ("Max open files", "Max processes", "Max file size"):
    if label not in limits:
        raise SystemExit(f"missing rlimit {label}")
if "Max core file size        0" not in limits:
    raise SystemExit("core dump limit was not cleared")
raw_fd = os.environ.get("NERFS_SESSION_TOKEN_FD")
if raw_fd is None or not raw_fd.isdigit():
    raise SystemExit("session token fd was not inherited")
token_fd = int(raw_fd)
info = os.fstat(token_fd)
if info.st_size != 64:
    raise SystemExit("session token fd has wrong size")
token = os.pread(token_fd, 64, 0).decode("ascii")


def exchange(conn, fields):
    conn.send(json.dumps(fields).encode("ascii"))
    return json.loads(conn.recv(16384))


with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
    conn.settimeout(5)
    conn.connect(str(state / "client.sock"))
    if exchange(conn, {"command": "snapshot"}).get("error") != "denied":
        raise SystemExit("unbound client read was accepted")
    if exchange(conn, {"command": "bind", "token": token}).get("bound") is not True:
        raise SystemExit("session capability binding failed")
    if exchange(conn, {"command": "snapshot"}) != {"generation": 0, "contents": ""}:
        raise SystemExit("bound client snapshot failed")

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
ctypes.set_errno(0)
result = libc.syscall(ptrace_number, 0, 0, 0, 0)
if result != -1 or ctypes.get_errno() != errno.EPERM:
    raise SystemExit("seccomp did not deny ptrace with EPERM")
(work / "child-marker").write_bytes(b"isolated")
print("SESSION_CHILD_OK")
"""


@dataclass(frozen=True)
class SessionPaths:
    """Installed commands and disposable roots shared by one smoke run."""

    session: Path
    broker: Path
    root: Path
    state: Path
    work: Path
    private_key: Path
    public_key: Path
    trust_store: Path
    audit_log: Path
    audit_checkpoint: Path


@dataclass(frozen=True)
class SessionCase:
    """One sandbox variant and the workspace path visible to its child."""

    sandbox: str
    work_argument: str
    landlock: bool = False


def require(condition, message):
    """Fail a smoke assertion with a concise diagnostic."""
    if not condition:
        raise RuntimeError(message)


def build_command(paths, case):
    """Assemble one exact signed-session command without shell interpolation."""
    command = [
        str(paths.session),
        "--client-uid", "1", "--client-gid", "1",
        "--workspace", "ws-session",
        "--allow-operation", "rec:", "--scope-prefix",
        "--scope-uses", "2", "--scope-ttl", "60",
        "--state", str(paths.state), "--workspace-dir", str(paths.work),
        "--signing-key", str(paths.private_key),
        "--public-key", str(paths.public_key),
        "--trust-store", str(paths.trust_store),
        "--broker", str(paths.broker), "--audit-log", str(paths.audit_log),
        "--audit-checkpoint", str(paths.audit_checkpoint),
        "--sandbox", case.sandbox,
    ]
    if case.landlock:
        command.append("--landlock")
    command.extend((
        "--quiet", "--",
        sys.executable, "-B", "-c", CHILD, case.work_argument,
        str(paths.state), str(seccomp.syscall_number("ptrace", platform.machine())),
    ))
    return command


def clean_environment():
    """Keep host secrets in the parent while verifying the session scrubs them."""
    environment = dict(os.environ)
    environment["NERFS_SECRET"] = "must-not-leak"
    environment["LD_PRELOAD"] = "/nonexistent/leak.so"
    return environment


def check_audit(audit_path, workspace, launcher_id):
    """Require a verified chain, origin-bound grant and no private material."""
    audit_log = audit.AuditLog(audit_path)
    records = audit_log.read_records()
    grants = [record for record in records if record["event"] == "grant"]
    require(len(grants) == 1, "signed session did not record one grant")
    grant = grants[0]
    require(grant.get("workspace_id") == workspace, "audit workspace mismatch")
    require(grant.get("launcher_id") == launcher_id, "audit launcher id mismatch")
    require(str(grant.get("session_id", "")).startswith("sess-"),
            "audit session id missing")
    require(len(grant.get("record_hash", "")) == 64, "audit chain hash missing")
    raw = audit_path.read_bytes()
    require(b"PRIVATE KEY" not in raw, "audit log contains private key material")
    return audit_log.chain_head()


def check_success(result, paths):
    """Assert child output, marker ownership and complete broker cleanup."""
    require(result.returncode == 0,
            f"signed session failed: {result.stderr.strip()}")
    require("SESSION_CHILD_OK" in result.stdout,
            f"child marker missing: {result.stdout!r}")
    marker = paths.work / "child-marker"
    require(marker.read_bytes() == b"isolated", "child write did not persist")
    require(marker.stat().st_uid == 1, "child output has wrong owner")
    for endpoint in ("operator.sock", "client.sock"):
        require(not (paths.state / endpoint).exists(),
                f"signed session left {endpoint}")


def check_checkpoint(paths):
    """Require a valid signed checkpoint at the final verified head."""
    checkpoint = audit.verify_log_against_checkpoint(
        paths.audit_log, paths.audit_checkpoint, paths.public_key,
        expected_log_id="ws-session",
    )
    logs = audit.AuditLog(paths.audit_log)
    head = logs.chain_head()
    require(checkpoint.chain_head == head, "checkpoint head does not match audit log")
    require(checkpoint.entry_count == len(logs.read_records()),
            "checkpoint entry count does not match audit log")
    return checkpoint


def check_checkpoint_rollback(paths, checkpoint):
    """Require an empty/truncated log copy to fail against the checkpoint."""
    truncated = paths.root / "truncated-audit.jsonl"
    truncated.write_bytes(b"")
    truncated.chmod(0o600)
    try:
        audit.verify_log_prefix(truncated, checkpoint)
    except audit.CheckpointError:
        return
    raise RuntimeError("truncated audit log passed its signed checkpoint")


def run_case(paths, case):
    """Run one signed session variant and return its completed process."""
    return subprocess.run(
        build_command(paths, case), capture_output=True, text=True, timeout=40,
        env=clean_environment(), check=False,
    )


def check_challenge_consumed(state):
    """Require the broker and launcher to leave no challenge file behind."""
    leftovers = list((state / "private").glob("*.origin-challenge.json"))
    require(not leftovers, f"origin challenge was not consumed: {leftovers}")


def check_replayed_grant(paths, uid):
    """Reject a retained signed grant against a new broker challenge."""
    grants = list((paths.state / "private").glob("*.origin-grant.json"))
    tokens = list((paths.state / "private").glob("*.session.token"))
    require(len(grants) == 1 and len(tokens) == 1, "session artifacts missing")
    bad_state = paths.root / f"replay-{uid}"
    bad_state.mkdir(mode=0o711)
    challenge = bad_state / "challenge.json"
    command = [
        str(paths.broker), str(bad_state), "--client-uid", uid,
        "--trust-store", str(paths.trust_store),
        "--session-id", "sess-replay",
        "--challenge-path", str(challenge),
        "--origin-grant", str(grants[0]),
        "--session-token-file", str(tokens[0]),
    ]
    print(f"Checking replay rejection for UID {uid}", flush=True)
    status, stderr = wait_for_replay(command, challenge)
    require(status != 0, f"origin replay for UID {uid} was accepted")
    require(any(marker in stderr for marker in (
        "origin grant is expired or not yet valid",
        "origin grant session nonce does not match",
        "origin grant client UID does not match",
        "origin grant session_id does not match challenge",
    )), f"replay broker exited without a grant rejection: {stderr}")
    require(not challenge.exists(), "rejected challenge was not discarded")
    for endpoint in ("client.sock", "operator.sock"):
        require(not (bad_state / endpoint).exists(),
                f"origin replay left {endpoint}")


def wait_for_replay(command, challenge):
    """Capture live guest diagnostics before terminating a stalled replay probe."""
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True)
    with process.stderr:
        try:
            _, stderr = process.communicate(timeout=45)
        except subprocess.TimeoutExpired as error:
            details = describe_process(process.pid)
            process.kill()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                details += "; still present after SIGKILL"
            raise RuntimeError(
                f"replay broker did not exit; challenge={challenge.exists()}; "
                f"{details}; stderr={error.stderr!r}"
            ) from error
        return process.returncode, stderr


def prepare_paths(binaries, root):
    """Create keys, enrolled trust store and per-session paths."""
    state = root / "state"
    work = root / "workspace"
    state.mkdir(mode=0o711)
    work.mkdir(mode=0o700)
    os.chown(work, 1, 1)
    private = root / "launcher.pem"
    public = root / "launcher.pub"
    launcher_id = origin.generate_keypair(private, public)
    store = root / "trust.json"
    trust.enroll_public_key(store, public)
    audit_log = root / "audit.jsonl"
    checkpoint = root / "audit-checkpoint.json"
    audit.initialize_checkpoint(
        audit_log, checkpoint,
        audit.CheckpointSigner("ws-session", private, public),
    )
    session_paths = SessionPaths(
        binaries / "nerfs-session", binaries / "nerfs-broker", root,
        state, work, private, public, store, audit_log, checkpoint,
    )
    return session_paths, launcher_id


def main(binaries):
    """Run setpriv seccomp session, challenge verification and replay checks."""
    with tempfile.TemporaryDirectory(prefix="nerfs-origin-session-") as directory:
        root = Path(directory)
        root.chmod(0o711)
        paths, launcher_id = prepare_paths(binaries, root)
        result = run_case(paths, SessionCase("setpriv", str(paths.work)))
        check_success(result, paths)
        check_challenge_consumed(paths.state)
        check_audit(paths.audit_log, "ws-session", launcher_id)
        checkpoint = check_checkpoint(paths)
        check_checkpoint_rollback(paths, checkpoint)
        check_replayed_grant(paths, "1")
        check_replayed_grant(paths, "2")
    print("Challenge origin, session binding, seccomp, checkpoint and replay rejection passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).absolute())
