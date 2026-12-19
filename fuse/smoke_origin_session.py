# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signed origin sessions, isolation and replay rejection in a VM."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from workspace_audit import AuditLog
from workspace_origin import generate_keypair


CHILD = r"""
import os
import sys
from pathlib import Path

work = Path(sys.argv[1])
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
    lines = [line for line in limits.splitlines() if line.startswith(label)]
    if not lines:
        raise SystemExit(f"missing rlimit {label}")
if "Max core file size        0" not in limits:
    raise SystemExit("core dump limit was not cleared")
(work / "child-marker").write_bytes(b"isolated")
print("SESSION_CHILD_OK")
"""


def require(condition, message):
    """Fail a smoke assertion with a concise diagnostic."""
    if not condition:
        raise RuntimeError(message)


def check_audit(audit_path, workspace, launcher_id):
    """Require origin-bound audit evidence and exclude private material."""
    records = AuditLog(audit_path).read_records()
    grants = [record for record in records if record["event"] == "grant"]
    require(len(grants) == 1, "signed session did not record one grant")
    grant = grants[0]
    require(grant.get("workspace_id") == workspace, "audit workspace mismatch")
    require(grant.get("launcher_id") == launcher_id, "audit launcher id mismatch")
    require(str(grant.get("session_id", "")).startswith("sess-"),
            "audit session id missing")
    raw = audit_path.read_bytes()
    require(b"PRIVATE KEY" not in raw, "audit log contains private key material")
    return grant


def check_replayed_grant(state, broker_binary, public_key):
    """Reject a valid signed grant under different session nonce and UID."""
    grant_path = next((state / "private").glob("*.origin.json"))
    session_nonce = json.loads(grant_path.read_text())["session_nonce"]
    for label, uid, nonce in (
        ("wrong-nonce", "1", "00" * 32),
        ("wrong-uid", "2", session_nonce),
    ):
        bad_state = state.parent / f"bad-{label}"
        bad_state.mkdir(mode=0o711)
        command = [
            str(broker_binary), str(bad_state), "--client-uid", uid,
            "--origin-grant", str(grant_path),
            "--origin-public-key", str(public_key),
            "--session-nonce", nonce,
        ]
        result = subprocess.run(
            command, capture_output=True, timeout=10, check=False,
        )
        require(result.returncode != 0, f"{label} origin replay was accepted")
        require(not (bad_state / "client.sock").exists(),
                f"{label} replay left a client socket")
        require(not (bad_state / "operator.sock").exists(),
                f"{label} replay left an operator socket")


def main(binaries):
    """Run one installed signed session and verify its cleanup and evidence."""
    session_binary = binaries / "nerfs-session"
    broker_binary = binaries / "nerfs-broker"
    with tempfile.TemporaryDirectory(prefix="nerfs-origin-session-") as work:
        root = Path(work)
        root.chmod(0o711)
        state, work_dir = root / "state", root / "workspace"
        state.mkdir(mode=0o711)
        work_dir.mkdir(mode=0o700)
        os.chown(work_dir, 1, 1)
        private = root / "launcher.pem"
        public = root / "launcher.pub"
        launcher_id = generate_keypair(private, public)
        audit_path = root / "audit.jsonl"
        environment = dict(os.environ)
        environment["NERFS_SECRET"] = "must-not-leak"
        environment["LD_PRELOAD"] = "/nonexistent/leak.so"
        command = [
            str(session_binary),
            "--client-uid", "1", "--client-gid", "1",
            "--workspace", "ws-session",
            "--allow-operation", "rec:", "--scope-prefix",
            "--scope-uses", "2", "--scope-ttl", "60",
            "--state", str(state), "--workspace-dir", str(work_dir),
            "--signing-key", str(private), "--public-key", str(public),
            "--broker", str(broker_binary), "--audit-log", str(audit_path),
            "--sandbox", "setpriv", "--quiet", "--",
            sys.executable, "-B", "-c", CHILD, str(work_dir),
        ]
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=30,
            env=environment, check=False,
        )
        require(result.returncode == 0,
                f"signed session failed: {result.stderr.strip()}")
        require("SESSION_CHILD_OK" in result.stdout,
                f"child marker missing: {result.stdout!r}")
        marker = work_dir / "child-marker"
        require(marker.read_bytes() == b"isolated", "child write did not persist")
        require(marker.stat().st_uid == 1, "child output has wrong owner")
        for endpoint in ("operator.sock", "client.sock"):
            require(not (state / endpoint).exists(),
                    f"signed session left {endpoint}")
        check_audit(audit_path, "ws-session", launcher_id)
        check_replayed_grant(state, broker_binary, public)
    print("Signed origin session, isolation, cleanup and replay rejection passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).absolute())
