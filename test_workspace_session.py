# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signed session preparation, broker wiring and bounded cleanup."""

import io
import os
import signal
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import workspace_isolation as isolation
import workspace_origin as origin
import workspace_session as session


class FakeProcess:
    """Small process double recording signals without spawning an executable."""

    def __init__(self, returncode=None):
        """Start live until a selected exit status is assigned."""
        self.returncode = returncode
        self.pid = 4242
        self.signals = []
        self.terminated = False
        self.killed = False

    def poll(self):
        """Report the configured exit status or liveness."""
        return self.returncode

    def send_signal(self, signum):
        """Record a direct signal."""
        self.signals.append(("send", int(signum)))

    def terminate(self):
        """Record a SIGTERM request."""
        self.terminated = True
        self.signals.append(("terminate", int(signal.SIGTERM)))

    def kill(self):
        """Record a SIGKILL request and make a subsequent wait succeed."""
        self.killed = True
        self.returncode = -9
        self.signals.append(("kill", int(signal.SIGKILL)))

    def wait(self, timeout=None):
        """Return the configured status."""
        if self.returncode is None:
            raise subprocess.TimeoutExpired(["fake"], timeout or 0)
        return self.returncode


class StubbornProcess(FakeProcess):
    """Process double that ignores SIGINT/SIGTERM until SIGKILL."""

    def __init__(self):
        """Start live and remember every signal/wait pair."""
        super().__init__(None)
        self.calls = []

    def poll(self):
        """Stay alive until killed."""
        return self.returncode

    def send_signal(self, signum):
        """Record SIGINT without exiting."""
        self.calls.append(("send", int(signum)))

    def terminate(self):
        """Record SIGTERM without exiting."""
        self.calls.append(("terminate",))

    def wait(self, timeout=None):
        """Time out until SIGKILL has been delivered."""
        self.calls.append(("wait", timeout))
        if self.killed:
            return -9
        raise subprocess.TimeoutExpired(["stubborn"], timeout or 0)

    def kill(self):
        """Record SIGKILL and mark the process dead."""
        self.killed = True
        self.returncode = -9
        self.calls.append(("kill",))


class SessionFixture(unittest.TestCase):
    """Shared disposable state and config helpers for session tests."""

    def setUp(self):
        """Create one disposable operator-owned root for each test."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root.chmod(0o711)
        self.identity = self.enterContext(
            mock.patch("workspace_session.isolation.validate_identity")
        )

        def local_chown(path, client_uid, client_gid, label):
            """Emulate privileged chown without changing test file ownership."""
            os.chmod(path, 0o700)

        self.chown = self.enterContext(
            mock.patch(
                "workspace_session._chown_new_directory", side_effect=local_chown,
            )
        )

    def config(self, **overrides):
        """Return a valid session config with a fixed disposable state path."""
        values = {
            "client_uid": 1,
            "workspace": "ws-session",
            "operation": "rec:",
            "prefix": True,
            "uses": 2,
            "ttl_ns": 30_000_000_000,
            "state_dir": self.root / "state",
            "quiet": True,
        }
        values.update(overrides)
        return session.SessionConfig(**values)

    def prepared(self, **overrides):
        """Prepare real signed state under the test's patched identity layer."""
        config = self.config(**overrides)
        return config, session.prepare_session(config, now_ns=123_456_789_000)

class SessionPreparationTests(SessionFixture):
    """Check private state, signed grants, config validation and broker argv."""

    def test_prepare_signs_grant_and_keeps_private_material_owner_only(self):
        """Bind the signed grant to workspace, UID, nonce and absolute deadline."""
        config = self.config(
            workspace="ws-signed",
            operation="nodes:",
            client_uid=7,
            uses=3,
            ttl_ns=45_000_000_000,
            prefix=True,
        )
        now = 500_000_000_000
        prepared = session.prepare_session(config, now_ns=now)
        self.assertFalse(prepared.ephemeral_state)
        self.assertTrue(prepared.ephemeral_key)
        self.assertTrue(prepared.ephemeral_work)
        self.assertEqual(prepared.grant.workspace, "ws-signed")
        self.assertEqual(prepared.grant.operation, "nodes:")
        self.assertEqual(prepared.grant.client_uid, 7)
        self.assertEqual(prepared.grant.issued_ns, now)
        self.assertEqual(prepared.grant.deadline_ns, now + 45_000_000_000)
        self.assertEqual(len(prepared.session_nonce), 64)
        self.assertEqual(len(prepared.launcher_id), 64)
        self.assertTrue(prepared.session_id.startswith("sess-"))
        grant_path = prepared.grant_path
        self.assertEqual(stat.S_IMODE(grant_path.lstat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(prepared.public_key_path.lstat().st_mode), 0o644,
        )
        private_key = prepared.private_dir / f"{prepared.session_id}.private.pem"
        self.assertEqual(stat.S_IMODE(private_key.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(prepared.state_dir.lstat().st_mode), 0o711)
        self.assertEqual(stat.S_IMODE(prepared.private_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(prepared.work_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(prepared.tmp_dir.lstat().st_mode), 0o700)
        record = origin.load_signed_grant(grant_path)
        self.assertEqual(record["signature"], record["signature"].lower())
        verified = origin.verify_grant(
            record,
            prepared.public_key_path,
            now_ns=now + 1,
            expected_nonce=prepared.session_nonce,
            expected_client_uid=7,
        )
        self.assertEqual(verified, prepared.grant)
        session._cleanup_prepared(prepared, config)
        self.assertFalse(prepared.work_dir.exists())
        self.assertTrue(prepared.grant_path.exists())

    def test_ephemeral_state_is_removed_and_explicit_workspace_is_preserved(self):
        """Delete disposable state while leaving an operator-requested work dir."""
        explicit = self.root / "explicit-work"
        config = self.config(
            client_uid=os.geteuid(),
            client_gid=os.getegid(),
            state_dir=None,
            workspace_dir=explicit,
        )
        prepared = session.prepare_session(config, now_ns=123)
        self.assertTrue(prepared.ephemeral_state)
        self.assertFalse(prepared.ephemeral_work)
        self.assertTrue(prepared.workspace_dir_created)
        self.assertTrue(prepared.state_dir.is_dir())
        self.assertTrue(explicit.is_dir())
        session._cleanup_prepared(prepared, config)
        self.assertFalse(prepared.state_dir.exists())
        self.assertTrue(explicit.exists())
        self.assertTrue((explicit / ".tmp").exists())

    def test_configured_keypair_roundtrips_and_mismatch_fails(self):
        """Use an operator keypair and reject a public key from another key."""
        keys = self.root / "keys"
        keys.mkdir()
        private = keys / "operator.pem"
        public = keys / "operator.pub"
        launcher_id = origin.generate_keypair(private, public)
        config = self.config(
            state_dir=None,
            signing_key=private,
            public_key=public,
        )
        prepared = session.prepare_session(config, now_ns=1000)
        self.assertFalse(prepared.ephemeral_key)
        self.assertEqual(prepared.launcher_id, launcher_id)
        record = origin.load_signed_grant(prepared.grant_path)
        self.assertEqual(
            origin.verify_grant(record, public, now_ns=1001).launcher_id,
            launcher_id,
        )
        session._cleanup_prepared(prepared, config)
        with self.assertRaises(ValueError):
            session.prepare_session(
                self.config(state_dir=None, signing_key=private), now_ns=1000,
            )
        with self.assertRaises(ValueError):
            session.prepare_session(
                self.config(state_dir=None, public_key=public), now_ns=1000,
            )
        second_private = keys / "second.pem"
        second_public = keys / "second.pub"
        origin.generate_keypair(second_private, second_public)
        with self.assertRaises(session.SessionError):
            session.prepare_session(
                self.config(
                    state_dir=None,
                    signing_key=private,
                    public_key=second_public,
                ),
                now_ns=1000,
            )

    def test_invalid_scope_types_and_bounds_are_rejected_before_setup(self):
        """Reject out-of-contract use/ttl/type fields and unsafe state paths."""
        invalid = [
            {"client_uid": True},
            {"client_uid": -1},
            {"uses": 0},
            {"uses": origin.MAX_USES + 1},
            {"ttl_ns": 0},
            {"ttl_ns": origin.MAX_TTL_NS + 1},
            {"prefix": 1},
            {"landlock": 1},
            {"sandbox": "invalid"},
            {"network": "invalid"},
            {"workspace": ""},
            {"command": "not-an-argv"},
        ]
        for overrides in invalid:
            with (
                self.subTest(overrides=overrides),
                self.assertRaises((TypeError, ValueError)),
            ):
                session.prepare_session(self.config(**overrides), now_ns=1)
        link = self.root / "state-link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(session.SessionError):
            session.prepare_session(self.config(state_dir=link), now_ns=1)

    def test_audit_log_must_already_be_owner_only(self):
        """Fail before launch for an unsafe audit file or missing parent."""
        audit = self.root / "audit.jsonl"
        audit.write_text("")
        audit.chmod(0o644)
        with self.assertRaises(session.SessionError):
            session.prepare_session(self.config(state_dir=None, audit_log=audit), now_ns=1)
        audit.chmod(0o600)
        good = session.prepare_session(
            self.config(state_dir=None, audit_log=audit), now_ns=1,
        )
        session._cleanup_prepared(good, self.config(state_dir=None))
        with self.assertRaises(ValueError):
            session._validate_audit_path(self.root / "missing" / "audit.jsonl")

    def test_broker_command_and_environment_derive_scope_only_from_grant(self):
        """Pass origin flags and scrub unrelated host environment variables."""
        config, prepared = self.prepared(audit_log=self.root / "audit.jsonl")
        command = session.broker_command(Path("/usr/bin/nerfs-broker"), config, prepared)
        self.assertEqual(command[0], "/usr/bin/nerfs-broker")
        self.assertEqual(command[1], str(prepared.state_dir))
        self.assertIn("--client-uid", command)
        self.assertIn("--origin-grant", command)
        self.assertIn("--origin-public-key", command)
        self.assertIn("--session-nonce", command)
        self.assertIn(prepared.session_nonce, command)
        self.assertIn("--audit-log", command)
        for forbidden in ("--workspace", "--allow-operation", "--scope-prefix",
                          "--scope-uses", "--scope-ttl"):
            self.assertNotIn(forbidden, command)
        with mock.patch.dict(
            os.environ,
            {
                "SECRET_TOKEN": "must-not-pass",
                "LD_PRELOAD": "/nonexistent/evil.so",
                "NERFS_ORIGIN_LIB": "/opt/libnerfs-origin.so",
                "BUILD_DIR": "/scratch/build",
            },
            clear=False,
        ):
            environment = session._broker_environment(prepared)
        self.assertEqual(environment["HOME"], str(prepared.private_dir))
        self.assertEqual(environment["TMPDIR"], str(prepared.private_dir))
        self.assertEqual(environment["NERFS_ORIGIN_LIB"], "/opt/libnerfs-origin.so")
        self.assertEqual(environment["BUILD_DIR"], "/scratch/build")
        self.assertNotIn("SECRET_TOKEN", environment)
        self.assertNotIn("LD_PRELOAD", environment)

class SessionRuntimeTests(SessionFixture):
    """Check readiness, signal escalation, launch orchestration and CLI errors."""

    def test_wait_for_broker_detects_exit_bad_socket_and_ready(self):
        """Bound readiness on process death, unsafe endpoints and timeout."""
        state = self.root / "state"
        state.mkdir(mode=0o711)
        exited = FakeProcess(9)
        with self.assertRaisesRegex(session.SessionError, "exited before readiness"):
            session._wait_for_broker(exited, state, 0.2)
        regular = state / "operator.sock"
        regular.write_text("not a socket")
        live = FakeProcess()
        with self.assertRaisesRegex(session.SessionError, "not an operator-owned socket"):
            session._wait_for_broker(live, state, 0.2)
        regular.unlink()
        with self.assertRaisesRegex(session.SessionError, "did not expose"):
            session._wait_for_broker(live, state, 0.01)
        socket_stat = os.stat_result(
            (stat.S_IFSOCK | 0o600, 0, 0, 0, os.geteuid(), os.getgid(), 0, 0, 0, 0)
        )
        with mock.patch("workspace_session.os.lstat", return_value=socket_stat):
            session._wait_for_broker(live, state, 0.2)

    def test_start_broker_failure_stops_process_and_reports_stderr(self):
        """Clean a broker that fails readiness and propagate one bounded reason."""
        config, prepared = self.prepared()
        fake = FakeProcess(3)
        log = io.BytesIO(b"first line\nthe useful last line\n")
        with (
            mock.patch("workspace_session.subprocess.Popen", return_value=fake) as popen,
            mock.patch(
                "workspace_session._wait_for_broker",
                side_effect=session.SessionError("not ready"),
            ),
            mock.patch("workspace_session.tempfile.TemporaryFile", return_value=log),
            mock.patch.object(session, "_stop_process", return_value=3) as stop,
            self.assertRaisesRegex(session.SessionError, "the useful last line"),
        ):
            session._start_broker(Path("/bin/true"), config, prepared, 1)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.kwargs["env"], session._broker_environment(prepared))
        stop.assert_called_once_with(fake, session.DEFAULT_BROKER_STOP_TIMEOUT)
        self.assertTrue(log.closed)

    def test_stop_process_escalates_bounded_signals(self):
        """Send SIGINT, SIGTERM then SIGKILL without ever waiting forever."""
        process = StubbornProcess()
        self.assertEqual(session._stop_process(process, 0.1), -9)
        self.assertEqual(
            process.calls,
            [
                ("send", int(signal.SIGINT)),
                ("wait", 0.1),
                ("terminate",),
                ("wait", 5),
                ("kill",),
                ("wait", 5),
            ],
        )

    def test_launch_orchestrates_child_status_and_complete_cleanup(self):
        """Start broker, execute child without a shell, stop broker and clean."""
        config, prepared = self.prepared()
        broker = FakeProcess(0)
        log = mock.Mock()
        child = FakeProcess(7)
        plan = isolation.IsolationPlan(
            ("/fake/child",), {"HOME": "/workspace"}, {"test": True},
            prepared.work_dir, prepared.tmp_dir,
        )
        with (
            mock.patch("workspace_session.resolve_broker", return_value=self.root / "brk") as resolve,
            mock.patch("workspace_session.prepare_session", return_value=prepared),
            mock.patch.object(session, "_start_broker", return_value=(broker, log)) as start,
            mock.patch.object(session, "session_plan", return_value=plan) as plan_call,
            mock.patch("workspace_session.subprocess.Popen", return_value=child) as popen,
            mock.patch.object(session, "_stop_process", return_value=0) as stop,
            mock.patch.object(session, "_cleanup_sockets") as cleanup_sockets,
            mock.patch.object(session, "_cleanup_prepared") as cleanup,
        ):
            status = session.launch_session(config)
        self.assertEqual(status, 7)
        resolve.assert_called_once_with(config.broker)
        start.assert_called_once_with(self.root / "brk", config, prepared, 1)
        plan_call.assert_called_once_with(config, prepared, 1, ("/bin/sh",))
        popen.assert_called_once_with(plan.command, env=plan.environment, close_fds=True)
        stop.assert_called_once_with(broker, session.DEFAULT_BROKER_STOP_TIMEOUT)
        cleanup_sockets.assert_called_once_with(prepared.state_dir)
        cleanup.assert_called_once_with(prepared, config)

    def test_launch_converts_signal_exit_and_cleans_after_failure(self):
        """Map a negative wait status to 128+signal and cleanup failed launches."""
        config, prepared = self.prepared()
        broker = FakeProcess(0)
        log = mock.Mock()
        child = FakeProcess(-signal.SIGTERM.value)
        plan = isolation.IsolationPlan(
            ("/fake/child",), {}, {"test": True}, prepared.work_dir, prepared.tmp_dir,
        )
        with (
            mock.patch("workspace_session.resolve_broker", return_value=self.root / "brk"),
            mock.patch("workspace_session.prepare_session", return_value=prepared),
            mock.patch.object(session, "_start_broker", return_value=(broker, log)),
            mock.patch.object(session, "session_plan", return_value=plan),
            mock.patch("workspace_session.subprocess.Popen", return_value=child),
            mock.patch.object(session, "_stop_process", return_value=0),
            mock.patch.object(session, "_cleanup_sockets"),
            mock.patch.object(session, "_cleanup_prepared") as cleanup,
        ):
            self.assertEqual(session.launch_session(config), 143)
        cleanup.assert_called_once_with(prepared, config)
        broker2 = FakeProcess(0)
        with (
            mock.patch("workspace_session.resolve_broker", return_value=self.root / "brk"),
            mock.patch("workspace_session.prepare_session", return_value=prepared),
            mock.patch.object(
                session, "_start_broker", side_effect=session.SessionError("no start"),
            ),
            mock.patch.object(session, "_cleanup_prepared") as cleanup_failure,
            self.assertRaisesRegex(session.SessionError, "no start"),
        ):
            session.launch_session(config)
        cleanup_failure.assert_called_once_with(prepared, config)
        self.assertIsNotNone(broker2)

    def test_resolve_broker_rejects_missing_or_non_executable(self):
        """Resolve only an executable regular broker path."""
        missing = self.root / "missing-broker"
        with self.assertRaises(session.SessionError):
            session.resolve_broker(missing)
        plain = self.root / "plain-broker"
        plain.write_text("#!/bin/sh\n")
        plain.chmod(0o644)
        with self.assertRaises(session.SessionError):
            session.resolve_broker(plain)
        plain.chmod(0o755)
        self.assertEqual(session.resolve_broker(plain), plain)

    def test_cli_builds_signed_scope_and_keeps_command_argv(self):
        """Parse bounded scope flags and never turn the command into shell text."""
        parser = session._build_parser()
        args = parser.parse_args([
            "--client-uid", "9", "--client-gid", "10",
            "--workspace", "ws-cli", "--allow-operation", "rec:",
            "--scope-prefix", "--scope-uses", "4", "--scope-ttl", "30",
            "--sandbox", "setpriv", "--network", "shared", "--landlock",
            "--", "/bin/sh", "-c", "printf '%s' \"$HOME\"",
        ])
        config = session._config_from_args(args)
        self.assertEqual(config.client_uid, 9)
        self.assertEqual(config.client_gid, 10)
        self.assertEqual(config.prefix, True)
        self.assertEqual(config.uses, 4)
        self.assertEqual(config.ttl_ns, 30_000_000_000)
        self.assertEqual(config.sandbox, "setpriv")
        self.assertTrue(config.landlock)
        self.assertEqual(config.command, ("/bin/sh", "-c", "printf '%s' \"$HOME\""))
        self.assertEqual(
            session._config_from_args(session._build_parser().parse_args([
                "--client-uid", "9", "--workspace", "w", "--allow-operation", "op",
            ])).command,
            ("/bin/sh",),
        )
        for bad in (0, -1, 86_401, True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                session._seconds_to_ns(bad)

    def test_main_reports_errors_as_exit_one_without_traceback(self):
        """Translate invalid CLI/config errors into concise non-zero status."""
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
            status = session.main([
                "--client-uid", "1", "--workspace", "ws",
                "--allow-operation", "op", "--scope-ttl", "0",
            ])
        self.assertEqual(status, 1)
        self.assertIn("nerfs-session:", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
