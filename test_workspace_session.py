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

import workspace_audit as audit
import workspace_isolation as isolation
import workspace_origin as origin
import workspace_session as session
import workspace_trust as trust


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

    def assert_private_modes(self, prepared):
        """Require exact owner and permission bits on session-private artifacts."""
        paths = (
            (prepared.grant_path, 0o600),
            (prepared.public_key_path, 0o644),
            (prepared.private_dir / f"{prepared.session_id}.private.pem", 0o600),
            (prepared.state_dir, 0o711),
            (prepared.private_dir, 0o700),
            (prepared.work_dir, 0o700),
            (prepared.tmp_dir, 0o700),
            (prepared.token_file, 0o600),
        )
        for path, mode in paths:
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), mode)
        self.assertEqual(
            stat.S_IMODE(prepared.seccomp_filter.lstat().st_mode), 0o644,
        )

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
        self.assert_private_modes(prepared)
        self.assertEqual(prepared.origin_mode, "direct")
        self.assertEqual(len(prepared.session_token), 64)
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
        self.assertIn("--session-token-file", command)
        self.assertIn(str(prepared.token_file), command)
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

class SessionTrustAndSeccompTests(SessionFixture):
    """Exercise challenge origin, bearer-token and seccomp session wiring."""

    def trust_config(self, **overrides):
        """Create one enrolled keypair and trust-store session configuration."""
        keys = self.root / "keys"
        keys.mkdir()
        private = keys / "launcher.pem"
        public = keys / "launcher.pub"
        launcher_id = origin.generate_keypair(private, public)
        store = keys / "trust.json"
        trust.enroll_public_key(store, public)
        values = {
            "signing_key": private,
            "public_key": public,
            "trust_store": store,
        }
        values.update(overrides)
        return self.config(**values), private, public, store, launcher_id

    def test_trust_mode_prepares_broker_challenge_without_presigning(self):
        """Leave the grant unsigned until the broker supplies its fresh nonce."""
        config, _private, _public, store, launcher_id = self.trust_config()
        prepared = session.prepare_session(config)
        self.assertEqual(prepared.origin_mode, "challenge")
        self.assertIsNone(prepared.grant)
        self.assertEqual(prepared.session_nonce, "")
        self.assertEqual(prepared.launcher_id, launcher_id)
        self.assertFalse(prepared.challenge_path.exists())
        self.assertFalse(prepared.grant_path.exists())
        self.assertEqual(prepared.trust_store, store)
        command = session.broker_command(Path("/usr/bin/nerfs-broker"), config, prepared)
        for flag in ("--trust-store", "--session-id", "--challenge-path",
                     "--origin-grant", "--session-token-file"):
            self.assertIn(flag, command)
        self.assertNotIn("--origin-public-key", command)
        self.assertNotIn("--session-nonce", command)

    def test_trust_mode_rejects_unenrolled_and_incomplete_credentials(self):
        """Require an actively enrolled key before starting a challenge session."""
        config, _private, _public, _store, _launcher_id = self.trust_config()
        other_private = self.root / "other.pem"
        other_public = self.root / "other.pub"
        origin.generate_keypair(other_private, other_public)
        bad = replace_config(config, signing_key=other_private, public_key=other_public)
        with self.assertRaises(session.SessionError):
            session.prepare_session(bad)
        with self.assertRaises(ValueError):
            session.prepare_session(self.config(trust_store=config.trust_store))

    def test_trust_audit_requires_existing_signed_checkpoint(self):
        """Require a signed checkpoint anchor whenever trusted audit is enabled."""
        log_path = self.root / "audit.jsonl"
        missing = self.root / "missing-checkpoint.json"
        config, _private, _public, _store, _launcher_id = self.trust_config(
            audit_log=log_path,
        )
        with self.assertRaisesRegex(ValueError, "require --audit-checkpoint"):
            session.prepare_session(config)
        config = replace_config(
            config, audit_checkpoint=missing,
        )
        with self.assertRaisesRegex(session.SessionError, "missing"):
            session.prepare_session(config)

    def test_checkpoint_broker_flags_depend_on_verification_anchor(self):
        """Use trust-store checkpoint verification and direct public-key fallback."""
        log_path = self.root / "audit.jsonl"
        checkpoint = self.root / "checkpoint.json"
        config, private, public, _store, _launcher_id = self.trust_config(
            audit_log=log_path, audit_checkpoint=checkpoint,
        )
        audit.initialize_checkpoint(
            log_path, checkpoint,
            audit.CheckpointSigner(config.workspace, private, public),
        )
        prepared = session.prepare_session(config)
        command = session.broker_command(Path("/usr/bin/nerfs-broker"), config, prepared)
        self.assertIn("--audit-checkpoint", command)
        self.assertIn("--audit-log-id", command)
        self.assertIn(config.workspace, command)
        self.assertNotIn("--audit-public-key", command)
        direct = replace_config(config, trust_store=None)
        direct_prepared = session.prepare_session(direct)
        direct_command = session.broker_command(
            Path("/usr/bin/nerfs-broker"), direct, direct_prepared,
        )
        self.assertIn("--audit-public-key", direct_command)

    def test_launcher_updates_checkpoint_and_refuses_log_rollback(self):
        """Advance the signed external head after broker output; deny truncation."""
        log_path = self.root / "audit.jsonl"
        checkpoint = self.root / "checkpoint.json"
        config, private, public, _store, _launcher_id = self.trust_config(
            audit_log=log_path, audit_checkpoint=checkpoint,
        )
        audit.initialize_checkpoint(
            log_path, checkpoint,
            audit.CheckpointSigner(config.workspace, private, public),
        )
        prepared = session.prepare_session(config)
        records = audit.AuditLog(log_path)
        record = records.append({
            "timestamp_ns": 10, "event": "grant", "decision": "allowed",
            "workspace_id": config.workspace, "operation": config.operation,
        })
        session._update_audit_checkpoint(config, prepared)
        verified = audit.verify_log_against_checkpoint(
            log_path, checkpoint, public, expected_log_id=config.workspace,
        )
        self.assertEqual(verified.entry_count, 1)
        self.assertEqual(verified.chain_head, record["record_hash"])
        log_path.write_bytes(b"")
        log_path.chmod(0o600)
        with self.assertRaisesRegex(session.SessionError, "checkpoint"):
            session._update_audit_checkpoint(config, prepared)

    def test_complete_challenge_binds_grant_to_nonce_and_enrolled_key(self):
        """Read the broker challenge, sign it and verify the resulting grant."""
        config, _private, _public, store, _launcher_id = self.trust_config()
        prepared = session.prepare_session(config)
        challenge = trust.new_challenge(
            prepared.session_id, config.client_uid, 4_000, 60_000_000_000,
        )
        trust.save_challenge(challenge, prepared.challenge_path)
        fake = FakeProcess()
        with mock.patch("workspace_session.clock_boottime_ns", return_value=5_000):
            observed = session._wait_for_challenge(
                fake, config, prepared, 1.0,
            )
            grant_submitted = session._submit_challenge_grant(
                config, prepared, observed,
            )
        self.assertEqual(observed, challenge)
        record = origin.load_signed_grant(prepared.grant_path)
        grant = trust.verify_grant_for_challenge(record, store, challenge, 6_000)
        self.assertEqual(grant, grant_submitted)
        self.assertEqual(grant.workspace, config.workspace)
        self.assertEqual(grant.operation, config.operation)
        self.assertEqual(grant.session_nonce, challenge.nonce)
        self.assertEqual(grant.uses, config.uses)

    def test_session_plan_binds_token_and_passes_prepared_seccomp_filter(self):
        """Expose only the filter and inherited token-fd environment to the plan."""
        config = self.config(sandbox="setpriv")
        prepared = session.prepare_session(config)
        sentinel = isolation.IsolationPlan(
            ("/bin/true",), {}, {"test": True}, prepared.work_dir, prepared.tmp_dir,
        )
        with mock.patch.object(
            isolation, "build_launch_plan", return_value=sentinel,
        ) as build:
            plan = session.session_plan(
                config, prepared, ("/bin/true",), token_fd=9,
            )
        self.assertIs(plan, sentinel)
        kwargs = build.call_args.kwargs
        self.assertEqual(kwargs["seccomp_filter"], prepared.seccomp_filter)
        self.assertEqual(
            kwargs["extra_environment"], {"NERFS_SESSION_TOKEN_FD": "9"},
        )
        self.assertEqual(kwargs["read_only_paths"], (prepared.state_dir,))


def replace_config(config, **changes):
    """Return one copy of a frozen session config with selected replacements."""
    from dataclasses import replace
    return replace(config, **changes)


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
        token_fd = os.open(os.devnull, os.O_RDONLY)
        with (
            mock.patch("workspace_session.resolve_broker", return_value=self.root / "brk") as resolve,
            mock.patch("workspace_session.prepare_session", return_value=prepared),
            mock.patch.object(session, "_start_broker", return_value=(broker, log)) as start,
            mock.patch.object(session, "session_plan", return_value=plan) as plan_call,
            mock.patch.object(
                session.binding, "create_token_memfd", return_value=token_fd,
            ),
            mock.patch("workspace_session.subprocess.Popen", return_value=child) as popen,
            mock.patch.object(session, "_stop_process", return_value=0) as stop,
            mock.patch.object(session, "_cleanup_sockets") as cleanup_sockets,
            mock.patch.object(session, "_cleanup_prepared") as cleanup,
        ):
            status = session.launch_session(config)
        self.assertEqual(status, 7)
        resolve.assert_called_once_with(config.broker)
        start.assert_called_once_with(self.root / "brk", config, prepared, 1)
        plan_call.assert_called_once_with(
            config, prepared, ("/bin/sh",), token_fd=token_fd,
        )
        popen.assert_called_once_with(
            plan.command, env=plan.environment, close_fds=True,
            pass_fds=(token_fd,),
        )
        with self.assertRaises(OSError):
            os.fstat(token_fd)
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
        self.assertTrue(config.seccomp)
        self.assertEqual(config.command, ("/bin/sh", "-c", "printf '%s' \"$HOME\""))
        minimal = session._config_from_args(session._build_parser().parse_args([
            "--client-uid", "9", "--workspace", "w", "--allow-operation", "op",
            "--no-seccomp", "--trust-store", str(self.root / "trust.json"),
        ]))
        self.assertFalse(minimal.seccomp)
        self.assertEqual(minimal.trust_store, self.root / "trust.json")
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
