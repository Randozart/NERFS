#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Launch a signed, scoped broker session and a hardened workspace command."""

import argparse
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import workspace_isolation as isolation
import workspace_origin as origin

DEFAULT_BROKER_START_TIMEOUT = 20.0
DEFAULT_BROKER_STOP_TIMEOUT = 20.0
DEFAULT_SCOPE_TTL_NS = 60_000_000_000
SOCKET_NAMES = ("operator.sock", "client.sock")
BROKER_ENV_ALLOWLIST = (
    "NERFS_WORKSPACE_LIB",
    "NERFS_SCOPE_LIB",
    "NERFS_NODES_LIB",
    "NERFS_AUDIT_LIB",
    "NERFS_ORIGIN_LIB",
    "BUILD_DIR",
)


class SessionError(RuntimeError):
    """A signed session could not be prepared, started or cleaned up."""


@dataclass(frozen=True)
class SessionConfig:
    """Explicit parameters for one disposable broker-backed session."""

    client_uid: int
    workspace: str
    operation: str
    client_gid: int | None = None
    prefix: bool = False
    uses: int = 1
    ttl_ns: int = DEFAULT_SCOPE_TTL_NS
    state_dir: Path | None = None
    workspace_dir: Path | None = None
    signing_key: Path | None = None
    public_key: Path | None = None
    broker: Path | None = None
    audit_log: Path | None = None
    sandbox: str = "bwrap"
    network: str = "shared"
    landlock: bool = False
    limits: isolation.IsolationLimits = field(default_factory=isolation.IsolationLimits)
    command: tuple[str, ...] = ("/bin/sh",)
    keep: bool = False
    quiet: bool = False


@dataclass(frozen=True)
class PreparedSession:
    """Files and signed contract created before the broker starts."""

    state_dir: Path
    private_dir: Path
    work_dir: Path
    tmp_dir: Path
    grant_path: Path
    public_key_path: Path
    session_id: str
    session_nonce: str
    launcher_id: str
    grant: origin.OriginGrant
    ephemeral_key: bool
    ephemeral_state: bool
    ephemeral_work: bool
    workspace_dir_created: bool = False


@dataclass
class _PreparationProgress:
    """Mutable artifacts tracked solely to roll back an incomplete prepare."""

    state: Path | None = None
    work: Path | None = None
    ephemeral_state: bool = False
    state_created: bool = False
    work_ephemeral: bool = False
    artifacts: list[Path] = field(default_factory=list)


def clock_boottime_ns():
    """Use the same suspend-inclusive clock as broker scope and grant checks."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _absolute_path(value, label):
    """Normalize one text path to absolute form without resolving symlinks."""
    if isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{label} must be a text path")
    try:
        text = os.fspath(value)
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error
    if not isinstance(text, str) or not text or any(c in text for c in "\0\r\n"):
        raise ValueError(f"{label} must be a non-empty text path")
    return Path(os.path.normpath(os.path.abspath(text)))


def _optional_absolute(value, label):
    """Normalize an optional path argument."""
    return None if value is None else _absolute_path(value, label)


def _validated_linux_id(value, label):
    """Require one concrete UID/GID within the signed Linux range."""
    if type(value) is not int or not 0 <= value <= isolation.MAX_LINUX_ID:
        raise ValueError(f"{label} must be a bounded Linux ID")
    return value


def _validate_scope_text(config):
    """Require non-empty bounded workspace and operation text fields."""
    for value, label in ((config.workspace, "workspace"), (config.operation, "operation")):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{label} must be a non-empty string")


def _validate_scope_limits(config):
    """Require bool prefix and Briev-bounded uses and deadline TTL."""
    if type(config.prefix) is not bool:
        raise TypeError("prefix must be a bool")
    if type(config.uses) is not int or not 1 <= config.uses <= origin.MAX_USES:
        raise ValueError("uses must be within the signed scope limit")
    if type(config.ttl_ns) is not int or not 0 < config.ttl_ns <= origin.MAX_TTL_NS:
        raise ValueError("ttl_ns must be within the signed scope limit")


def _validate_execution_options(config):
    """Validate sandbox, network, booleans and supplied resource limits."""
    if config.sandbox not in {"bwrap", "setpriv"}:
        raise ValueError("sandbox must be 'bwrap' or 'setpriv'")
    if config.network not in {"shared", "isolated"}:
        raise ValueError("network must be 'shared' or 'isolated'")
    for name in ("landlock", "keep", "quiet"):
        if type(getattr(config, name)) is not bool:
            raise TypeError(f"{name} must be a bool")
    if not isinstance(config.limits, isolation.IsolationLimits):
        raise TypeError("limits must be an IsolationLimits instance")


def _validate_config(config):
    """Reject ambiguous types and out-of-contract scope values before setup."""
    if not isinstance(config, SessionConfig):
        raise TypeError("config must be a SessionConfig")
    _validated_linux_id(config.client_uid, "client_uid")
    client_gid = config.client_uid if config.client_gid is None else config.client_gid
    client_gid = _validated_linux_id(client_gid, "client_gid")
    _validate_scope_text(config)
    _validate_scope_limits(config)
    _validate_execution_options(config)
    command = isolation.validate_command(config.command)
    return client_gid, command


def _checked_directory(path, *, owner, mode, label):
    """Require a real directory with exact owner and mode, never a symlink."""
    try:
        info = os.lstat(path)
    except OSError as error:
        raise SessionError(f"{label} is unavailable: {path}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise SessionError(f"{label} must be a real directory: {path}")
    if info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode:
        raise SessionError(f"{label} must be owned by the operator with mode {mode:04o}")
    return info


def _ensure_state_dir(path):
    """Create or verify the operator-owned 0711 parent required by the broker."""
    owner = os.geteuid()
    if os.path.lexists(path):
        _checked_directory(path, owner=owner, mode=0o711, label="session state")
        return False
    try:
        os.mkdir(path, 0o711)
        # The broker requires an operator-owned traversal-only root.
        os.chmod(path, 0o711)  # nosec B103
    except OSError as error:
        raise SessionError(f"cannot create session state directory: {path}") from error
    _checked_directory(path, owner=owner, mode=0o711, label="session state")
    return True


def _ensure_private_dir(state_dir):
    """Create or verify the operator-only directory holding signed material."""
    private = state_dir / "private"
    owner = os.geteuid()
    if os.path.lexists(private):
        _checked_directory(private, owner=owner, mode=0o700, label="private state")
        return private
    try:
        os.mkdir(private, 0o700)
        os.chmod(private, 0o700)
    except OSError as error:
        raise SessionError("cannot create private session state") from error
    _checked_directory(private, owner=owner, mode=0o700, label="private state")
    return private


def _chown_new_directory(path, client_uid, client_gid, label):
    """Give a newly created workspace directory to the distinct client UID."""
    try:
        os.chown(path, client_uid, client_gid, follow_symlinks=False)
        os.chmod(path, 0o700)
    except OSError as error:
        raise SessionError(f"cannot assign {label} to the client UID") from error
    _checked_directory(path, owner=client_uid, mode=0o700, label=label)
    try:
        info = os.lstat(path)
    except OSError as error:
        raise SessionError(f"{label} disappeared after assignment") from error
    if info.st_gid != client_gid:
        raise SessionError(f"{label} has an unexpected group")


def _create_default_work(state_dir, config, client_gid, session_id):
    """Create a unique disposable work directory inside operator state."""
    work = state_dir / f"work-{session_id}"
    if os.path.lexists(work):
        raise SessionError("session work directory already exists")
    try:
        os.mkdir(work, 0o700)
    except OSError as error:
        raise SessionError("cannot create session work directory") from error
    _chown_new_directory(work, config.client_uid, client_gid, "workspace directory")
    return work, True, True


def _validate_explicit_work(config, state_dir):
    """Validate a requested persistent work directory without owning private state."""
    work = _absolute_path(config.workspace_dir, "workspace_dir")
    if work == state_dir or work == state_dir / "private":
        raise ValueError("workspace_dir must not be the session state directory")
    if work.is_relative_to(state_dir / "private"):
        raise ValueError("workspace_dir must not be inside private state")
    return work


def _create_explicit_work(work, config, client_gid):
    """Create a missing explicit work directory or validate an existing one."""
    if os.path.lexists(work):
        _checked_directory(
            work, owner=config.client_uid, mode=0o700, label="workspace directory",
        )
        return False
    try:
        os.mkdir(work, 0o700)
    except OSError as error:
        raise SessionError("cannot create workspace directory") from error
    _chown_new_directory(work, config.client_uid, client_gid, "workspace directory")
    return True


def _prepare_tmp_dir(work, config, client_gid):
    """Create or verify the private per-session temporary directory."""
    tmp_dir = work / ".tmp"
    if os.path.lexists(tmp_dir):
        _checked_directory(
            tmp_dir, owner=config.client_uid, mode=0o700, label="session tmp",
        )
        return tmp_dir
    try:
        os.mkdir(tmp_dir, 0o700)
    except OSError as error:
        raise SessionError("cannot create session tmp directory") from error
    _chown_new_directory(tmp_dir, config.client_uid, client_gid, "session tmp")
    return tmp_dir


def _prepare_workspace(config, state_dir, client_gid, session_id):
    """Create the controlled work and temporary directories for the session."""
    if config.workspace_dir is None:
        work, ephemeral_work, workspace_created = _create_default_work(
            state_dir, config, client_gid, session_id,
        )
    else:
        work = _validate_explicit_work(config, state_dir)
        workspace_created = _create_explicit_work(work, config, client_gid)
        ephemeral_work = False
    tmp_dir = _prepare_tmp_dir(work, config, client_gid)
    return work, tmp_dir, ephemeral_work, workspace_created


def _origin_keys(config, private_dir, session_id):
    """Select configured credentials or generate an explicitly ephemeral pair."""
    if config.signing_key is None and config.public_key is not None:
        raise ValueError("--public-key requires --signing-key")
    if config.signing_key is None:
        private_key = private_dir / f"{session_id}.private.pem"
        public_key = private_dir / f"{session_id}.public.pem"
        try:
            launcher_id = origin.generate_keypair(private_key, public_key)
        except origin.OriginError as error:
            raise SessionError(f"cannot create ephemeral origin key: {error}") from error
        return private_key, public_key, launcher_id, True
    private_key = _absolute_path(config.signing_key, "signing_key")
    if config.public_key is None:
        raise ValueError("--signing-key requires --public-key for verification")
    public_key = _absolute_path(config.public_key, "public_key")
    try:
        launcher_id = origin.public_key_id(public_key)
    except origin.OriginError as error:
        raise SessionError(f"invalid origin public key: {error}") from error
    return private_key, public_key, launcher_id, False


def _validate_audit_path(path):
    """Verify an existing owner-only audit file before exposing it to the broker."""
    if path is None:
        return
    if not path.parent.is_dir():
        raise ValueError("audit log parent directory is missing")
    if not os.path.lexists(path):
        return
    try:
        info = os.lstat(path)
    except OSError as error:
        raise SessionError("audit log cannot be inspected") from error
    if not stat.S_ISREG(info.st_mode):
        raise SessionError("audit log must be a regular file")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise SessionError("audit log must be owned by the operator with mode 0600")


def _cleanup_prepared(prepared, config, *, remove_ephemeral=True):
    """Remove only directories this invocation owns; preserve fixed state."""
    if not remove_ephemeral or config.keep:
        return
    try:
        if prepared.ephemeral_state:
            shutil.rmtree(prepared.state_dir, ignore_errors=False)
        elif prepared.ephemeral_work and os.path.lexists(prepared.work_dir):
            shutil.rmtree(prepared.work_dir, ignore_errors=False)
    except OSError as error:
        print(f"nerfs-session: could not remove disposable session files: {error}", file=sys.stderr)


def _create_state(configured):
    """Create or validate operator state and report whether it is disposable."""
    state = _optional_absolute(configured, "state_dir")
    if state is not None:
        return state, False, _ensure_state_dir(state)
    try:
        state = Path(tempfile.mkdtemp(prefix="nerfs-session-"))
        # The broker requires an operator-owned traversal-only root.
        os.chmod(state, 0o711)  # nosec B103
    except OSError as error:
        raise SessionError("cannot create disposable session state") from error
    _checked_directory(state, owner=os.geteuid(), mode=0o711, label="session state")
    return state, True, True


def _issued_time(now_ns):
    """Read or accept a bounded CLOCK_BOOTTIME timestamp."""
    issued = clock_boottime_ns() if now_ns is None else now_ns
    if type(issued) is not int or issued < 0:
        raise ValueError("now_ns must be a non-negative integer")
    return issued


def _sign_session_grant(config, private_dir, session_id, session_nonce, now_ns):
    """Create credentials, sign one grant, persist it and report ephemeral files."""
    private_key, public_key, launcher_id, ephemeral_key = _origin_keys(
        config, private_dir, session_id,
    )
    issued = _issued_time(now_ns)
    grant = origin.OriginGrant(
        workspace=config.workspace,
        operation=config.operation,
        prefix=config.prefix,
        uses=config.uses,
        client_uid=config.client_uid,
        session_id=session_id,
        session_nonce=session_nonce,
        issued_ns=issued,
        deadline_ns=issued + config.ttl_ns,
        launcher_id=launcher_id,
    )
    try:
        record = origin.sign_grant(grant, private_key, public_key)
        grant_path = private_dir / f"{session_id}.origin.json"
        origin.save_signed_grant(record, grant_path)
    except origin.OriginError as error:
        raise SessionError(f"cannot sign origin grant: {error}") from error
    ephemeral_paths = (private_key, public_key) if ephemeral_key else ()
    return grant, grant_path, public_key, ephemeral_key, ephemeral_paths


def _remove_artifact(artifact):
    """Unlink one incomplete preparation artifact, ignoring absence."""
    try:
        artifact.unlink()
    except OSError:
        pass


def _cleanup_failed_preparation(progress):
    """Remove only files and directories created by an incomplete preparation."""
    for artifact in progress.artifacts:
        _remove_artifact(artifact)
    if progress.ephemeral_state and progress.state is not None:
        shutil.rmtree(progress.state, ignore_errors=True)
        return
    if progress.work_ephemeral and progress.work is not None:
        shutil.rmtree(progress.work, ignore_errors=True)
        return
    if progress.state_created and progress.state is not None:
        try:
            progress.state.rmdir()
        except OSError:
            pass


def prepare_session(config, *, now_ns=None):
    """Create private session state and sign one live launcher origin grant."""
    client_gid, _command = _validate_config(config)
    isolation.validate_identity(config.client_uid, client_gid)
    progress = _PreparationProgress()
    try:
        progress.state, progress.ephemeral_state, progress.state_created = (
            _create_state(config.state_dir)
        )
        private = _ensure_private_dir(progress.state)
        session_id = f"sess-{secrets.token_hex(8)}"
        session_nonce = secrets.token_hex(32)
        progress.work, tmp_dir, progress.work_ephemeral, work_created = (
            _prepare_workspace(config, progress.state, client_gid, session_id)
        )
        grant, grant_path, public_key, ephemeral_key, ephemeral_paths = (
            _sign_session_grant(config, private, session_id, session_nonce, now_ns)
        )
        progress.artifacts = [*ephemeral_paths, grant_path]
        _validate_audit_path(_optional_absolute(config.audit_log, "audit_log"))
        return PreparedSession(
            state_dir=progress.state,
            private_dir=private,
            work_dir=progress.work,
            tmp_dir=tmp_dir,
            grant_path=grant_path,
            public_key_path=public_key,
            session_id=session_id,
            session_nonce=session_nonce,
            launcher_id=grant.launcher_id,
            grant=grant,
            ephemeral_key=ephemeral_key,
            ephemeral_state=progress.ephemeral_state,
            ephemeral_work=progress.work_ephemeral,
            workspace_dir_created=work_created,
        )
    except BaseException:
        _cleanup_failed_preparation(progress)
        raise


def _configured_broker(configured):
    """Validate one caller-selected broker executable path."""
    candidate = _absolute_path(configured, "broker")
    try:
        info = os.stat(candidate)
    except OSError as error:
        raise SessionError(f"broker executable is unavailable: {candidate}") from error
    if not stat.S_ISREG(info.st_mode) or not os.access(candidate, os.X_OK):
        raise SessionError(f"broker is not an executable regular file: {candidate}")
    return candidate


def _default_broker_paths():
    """Yield installed and checkout-adjacent broker candidates in order."""
    installed = shutil.which("nerfs-broker", path=isolation.TRUSTED_TOOL_PATH)
    if installed:
        yield Path(installed)
    yield Path(__file__).resolve().parent / "workspace_broker.py"


def resolve_broker(configured=None):
    """Resolve an installed or sibling broker executable without a shell."""
    if configured is not None:
        return _configured_broker(configured)
    for candidate in _default_broker_paths():
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise SessionError("cannot locate nerfs-broker; pass --broker PATH")


def broker_command(broker, config, prepared):
    """Build the signed-origin broker invocation; scope comes only from the grant."""
    command = [
        str(broker),
        str(prepared.state_dir),
        "--client-uid",
        str(config.client_uid),
        "--origin-grant",
        str(prepared.grant_path),
        "--origin-public-key",
        str(prepared.public_key_path),
        "--session-nonce",
        prepared.session_nonce,
    ]
    audit = _optional_absolute(config.audit_log, "audit_log")
    if audit is not None:
        command.extend(("--audit-log", str(audit)))
    return command


def _broker_environment(prepared):
    """Pass only runtime library selection and controlled locale to the broker."""
    environment = {
        "HOME": str(prepared.private_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": str(prepared.private_dir),
    }
    for name in BROKER_ENV_ALLOWLIST:
        value = os.environ.get(name)
        if value is not None:
            environment[name] = value
    return environment


def _endpoint_ready(state_dir, name, owner):
    """Return whether one operator-owned socket endpoint is ready."""
    path = state_dir / name
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise SessionError(f"cannot inspect broker endpoint {name}") from error
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner:
        raise SessionError(f"broker endpoint is not an operator-owned socket: {name}")
    return True


def _endpoints_ready(state_dir, owner):
    """Check both authenticated endpoints without nesting per-poll loops."""
    return all(_endpoint_ready(state_dir, name, owner) for name in SOCKET_NAMES)


def _wait_for_broker(process, state_dir, timeout):
    """Wait until both authenticated sockets exist and the broker is still live."""
    deadline = time.monotonic() + timeout
    owner = os.geteuid()
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SessionError(
                f"broker exited before readiness with status {process.returncode}"
            )
        if _endpoints_ready(state_dir, owner):
            return
        time.sleep(0.02)
    raise SessionError("broker did not expose operator and client sockets in time")


def _parent_death_broker_command(command):
    """Wrap the broker so it is killed if the launcher disappears unexpectedly."""
    setpriv = shutil.which("setpriv", path=isolation.TRUSTED_TOOL_PATH)
    if setpriv is None:
        raise SessionError("setpriv is required to parent-bind the broker process")
    return [setpriv, "--pdeathsig=kill", "--", *command]


def _start_broker(broker, config, prepared, client_gid):
    """Start the broker with a bounded startup window and retained diagnostics."""
    command = _parent_death_broker_command(broker_command(broker, config, prepared))
    log = tempfile.TemporaryFile()  # noqa: SIM115 - retained until broker shutdown
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=log,
            env=_broker_environment(prepared),
            close_fds=True,
            start_new_session=True,
        )
    except OSError as error:
        log.close()
        raise SessionError(f"cannot start broker: {error}") from error
    try:
        _wait_for_broker(process, prepared.state_dir, DEFAULT_BROKER_START_TIMEOUT)
    except BaseException as error:
        status = _stop_process(process, DEFAULT_BROKER_STOP_TIMEOUT)
        _cleanup_sockets(prepared.state_dir)
        log.flush()
        log.seek(0)
        detail = log.read(4096).decode("utf-8", errors="replace").strip()
        log.close()
        if isinstance(error, SessionError):
            message = f"broker failed to become ready (status {status})"
            if detail:
                message = f"{message}: {detail.splitlines()[-1]}"
            raise SessionError(message) from error
        raise
    return process, log


def _stop_process(process, timeout):
    """Terminate one child with escalating bounded signals."""
    if process.poll() is not None:
        return process.returncode
    try:
        process.send_signal(signal.SIGINT)
        return process.wait(timeout=timeout)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        pass
    except OSError:
        pass
    try:
        process.terminate()
        return process.wait(timeout=5)
    except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
        pass
    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass
    return process.wait(timeout=5)


def _cleanup_sockets(state_dir):
    """Remove confirmed-dead socket files owned by this operator."""
    owner = os.geteuid()
    for name in SOCKET_NAMES:
        path = state_dir / name
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISSOCK(info.st_mode) and info.st_uid == owner:
            try:
                path.unlink()
            except OSError:
                pass


def _exit_status(returncode):
    """Translate a negative wait status into a conventional shell status."""
    return 128 + (-returncode) if returncode < 0 else returncode


def _install_forwarding(active_child, pending_signal, phase=None):
    """Forward terminal signals while keeping startup/cleanup deterministic."""
    previous = {}
    state = ["running"] if phase is None else phase

    def forward(signum, frame):
        pending_signal[0] = signum
        child = active_child[0]
        if child is not None and child.poll() is None:
            try:
                os.kill(child.pid, signum)
            except (ProcessLookupError, OSError):
                pass
            return
        if state[0] == "starting":
            raise SessionError(f"session interrupted during startup by signal {signum}")

    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, forward)
        except (ValueError, OSError):
            previous.pop(signum, None)
    return previous


def _restore_forwarding(previous):
    """Restore prior handlers after launcher orchestration finishes."""
    for signum, handler in previous.items():
        try:
            signal.signal(signum, handler)
        except (ValueError, OSError):
            pass


def session_plan(config, prepared, client_gid, command):
    """Build the isolated child command with only the broker state exposed read-only."""
    return isolation.build_launch_plan(
        command,
        client_uid=config.client_uid,
        client_gid=client_gid,
        work_dir=prepared.work_dir,
        home=prepared.work_dir,
        tmp_dir=prepared.tmp_dir,
        environment=os.environ,
        sandbox=config.sandbox,
        network=config.network,
        landlock=config.landlock,
        limits=config.limits,
        read_only_paths=(prepared.state_dir,),
        user="workspace",
    )


def _diagnose_session(config, prepared):
    """Print non-secret session facts unless quiet mode is requested."""
    if config.quiet:
        return
    key_kind = "ephemeral-key" if prepared.ephemeral_key else "configured-key"
    landlock = "on" if config.landlock else "off"
    print(
        f"nerfs-session: {prepared.session_id} {key_kind} "
        f"sandbox={config.sandbox} network={config.network} landlock={landlock}",
        file=sys.stderr,
    )


def _spawn_isolated(plan, pending_signal):
    """Launch one exact no-shell plan and forward an already pending signal."""
    try:
        child = subprocess.Popen(
            plan.command,
            env=plan.environment,
            close_fds=True,
        )
    except OSError as error:
        raise SessionError(f"cannot launch isolated command: {error}") from error
    if pending_signal[0] is not None and child.poll() is None:
        try:
            os.kill(child.pid, pending_signal[0])
        except (ProcessLookupError, OSError):
            pass
    return child


def _retire_broker(process, prepared):
    """Stop the broker cleanly, then remove only stale operator-owned sockets."""
    status = _stop_process(process, DEFAULT_BROKER_STOP_TIMEOUT)
    if prepared is not None:
        _cleanup_sockets(prepared.state_dir)
    return status


def _abort_active_child(child):
    """Terminate an unexpected still-running child with bounded escalation."""
    if child is None or child.poll() is not None:
        return
    try:
        child.send_signal(signal.SIGTERM)
        child.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        try:
            child.kill()
            child.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _finalize_launch(config, prepared, broker_process, broker_log, active_child):
    """Release every process, socket and disposable directory after launch."""
    _abort_active_child(active_child[0])
    active_child[0] = None
    if broker_process is not None:
        _stop_process(broker_process, DEFAULT_BROKER_STOP_TIMEOUT)
        if prepared is not None:
            _cleanup_sockets(prepared.state_dir)
    if broker_log is not None:
        broker_log.close()
    if prepared is not None:
        _cleanup_prepared(prepared, config)


def launch_session(config):
    """Start a signed broker, run the isolated command and clean all authority."""
    client_gid, command = _validate_config(config)
    isolation.validate_identity(config.client_uid, client_gid)
    broker = resolve_broker(config.broker)
    prepared = None
    broker_process = None
    broker_log = None
    active_child = [None]
    pending_signal = [None]
    phase = ["starting"]
    previous = _install_forwarding(active_child, pending_signal, phase)
    try:
        prepared = prepare_session(config)
        broker_process, broker_log = _start_broker(
            broker, config, prepared, client_gid,
        )
        phase[0] = "running"
        plan = session_plan(config, prepared, client_gid, command)
        _diagnose_session(config, prepared)
        child = _spawn_isolated(plan, pending_signal)
        active_child[0] = child
        child_status = child.wait()
        active_child[0] = None
        phase[0] = "cleanup"
        broker_status = _retire_broker(broker_process, prepared)
        broker_process = None
        if broker_status != 0:
            raise SessionError(f"broker exited with status {broker_status}")
        return _exit_status(child_status)
    finally:
        phase[0] = "cleanup"
        _restore_forwarding(previous)
        _finalize_launch(config, prepared, broker_process, broker_log, active_child)


def _seconds_to_ns(seconds):
    """Convert a bounded positive CLI TTL in seconds to nanoseconds."""
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("--scope-ttl must be a positive integer")
    ttl_ns = seconds * 1_000_000_000
    if ttl_ns > origin.MAX_TTL_NS:
        raise ValueError("--scope-ttl exceeds the signed scope limit")
    return ttl_ns


def _build_parser():
    """Define the installed signed-session launcher command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-uid", type=int, required=True)
    parser.add_argument("--client-gid", type=int)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--allow-operation", required=True)
    parser.add_argument("--scope-prefix", action="store_true")
    parser.add_argument("--scope-uses", type=int, default=1)
    parser.add_argument("--scope-ttl", type=int, default=60)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--workspace-dir", type=Path)
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--broker", type=Path)
    parser.add_argument("--audit-log", type=Path)
    parser.add_argument(
        "--sandbox", choices=("bwrap", "setpriv"), default="bwrap",
        help="kernel namespace view (bwrap) or host view with setpriv wrappers",
    )
    parser.add_argument(
        "--network", choices=("shared", "isolated"), default="shared",
        help="bwrap network namespace mode; isolated requires bwrap",
    )
    parser.add_argument(
        "--landlock", action="store_true",
        help="add setpriv Landlock allowlist (requires --sandbox setpriv)",
    )
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def _config_from_args(args):
    """Translate parsed CLI arguments into one validated session configuration."""
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        command = ["/bin/sh"]
    return SessionConfig(
        client_uid=args.client_uid,
        client_gid=args.client_gid,
        workspace=args.workspace,
        operation=args.allow_operation,
        prefix=args.scope_prefix,
        uses=args.scope_uses,
        ttl_ns=_seconds_to_ns(args.scope_ttl),
        state_dir=args.state,
        workspace_dir=args.workspace_dir,
        signing_key=args.signing_key,
        public_key=args.public_key,
        broker=args.broker,
        audit_log=args.audit_log,
        sandbox=args.sandbox,
        network=args.network,
        landlock=args.landlock,
        command=tuple(command),
        keep=args.keep,
        quiet=args.quiet,
    )


def main(argv=None):
    """Run the installed `nerfs-session` command with concise failure diagnostics."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return launch_session(_config_from_args(args))
    except KeyboardInterrupt:
        print("nerfs-session: interrupted", file=sys.stderr)
        return 130
    except (SessionError, isolation.IsolationTimeout, OSError, PermissionError, ValueError) as error:
        print(f"nerfs-session: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
