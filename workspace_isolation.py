# SPDX-License-Identifier: GPL-2.0-only
"""Build fail-closed Linux launch plans for a distinct workspace account."""

import os
import re
import shutil
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import workspace_seccomp as seccomp

DEFAULT_PATH = "/usr/bin:/bin"
TRUSTED_TOOL_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_LINUX_ID = 2**32 - 2
MAX_RLIMIT = 2**63 - 1
BAD_PATH_CHARS = "\0\r\n"
SAFE_LOCALE = re.compile(
    r"^[A-Za-z]{2,8}(?:_[A-Z]{2})?(?:\.[A-Za-z0-9-]+)?(?:@[A-Za-z0-9-]+)?$"
)
SAFE_TERM = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
SAFE_EXTRA_ENV = re.compile(r"^NERFS_[A-Z0-9_]{1,63}$")
MAX_EXTRA_ENV_VALUE = 1024
WORKSPACE_RIGHTS = (
    "read-file,read-dir,write-file,remove-file,remove-dir,make-reg,make-dir,"
    "make-sock,make-sym,make-fifo,truncate,refer,execute"
)
RUNTIME_DIR_RIGHTS = "read-file,read-dir,execute"
READ_ONLY_DIR_RIGHTS = "read-file,read-dir"
RUNTIME_BWRAP_DIRS = ("/bin", "/sbin", "/lib", "/lib64")
RUNTIME_LANDLOCK_DIRS = ("/usr", *RUNTIME_BWRAP_DIRS)
RUNTIME_READ_ONLY_DIRS = ("/etc/ssl/certs", "/etc/ca-certificates")
RUNTIME_READ_FILES = (
    "/etc/ld.so.cache",
    "/etc/ld.so.preload",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/gai.conf",
    "/etc/ssl/certs/ca-certificates.crt",
)
DEVICE_FILES = (
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/fuse",
)
DEFAULT_PLAN_OPTIONS = {
    "environment": None,
    "sandbox": "bwrap",
    "network": "shared",
    "landlock": False,
    "limits": None,
    "tool_paths": None,
    "read_only_paths": (),
    "seccomp_filter": None,
    "extra_environment": None,
    "user": "workspace",
}


@dataclass(frozen=True)
class IsolationLimits:
    """Bounded per-launch resource limits passed to prlimit."""

    nofile: int = 64
    nproc: int = 64
    fsize: int = 16 * 1024 * 1024
    core: int = 0

    def __post_init__(self):
        """Reject non-integers, negative values and impossible signed limits."""
        for name in ("nofile", "nproc", "fsize", "core"):
            _require_limit(getattr(self, name), name)
        if self.nofile == 0 or self.nproc == 0:
            raise ValueError("nofile and nproc limits must be positive")


@dataclass(frozen=True)
class IsolationPlan:
    """One fully specified process launch and its claimed mechanisms."""

    command: tuple[str, ...]
    environment: dict[str, str]
    mechanisms: dict[str, object]
    work_dir: Path
    tmp_dir: Path


@dataclass(frozen=True)
class _PlanOptions:
    """Normalized keyword options for one launch-plan construction."""

    identity: tuple[int, int]
    environment: Mapping
    sandbox: str
    network: str
    landlock: bool
    limits: IsolationLimits
    tool_paths: Mapping | None
    read_only_paths: tuple[Path, ...]
    seccomp_filter: Path | None
    extra_environment: Mapping
    user: str


class IsolationTimeout(RuntimeError):
    """An isolated child remained alive beyond the bounded wait."""


def _require_limit(value, name):
    """Validate one signed non-negative resource limit."""
    if type(value) is not int or not 0 <= value <= MAX_RLIMIT:
        raise ValueError(f"{name} must be a non-negative signed 64-bit integer")


def _safe_path_text(text):
    """Report whether one text path is absolute, normalized and unescaped."""
    if not text or any(character in text for character in BAD_PATH_CHARS):
        return False
    return os.path.isabs(text) and os.path.normpath(text) == text


def _path_text(value, label):
    """Accept one absolute, normalized path without control characters."""
    if isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{label} must be a text path")
    try:
        text = os.fspath(value)
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error
    if not isinstance(text, str):
        raise TypeError(f"{label} must be a text path")
    if not _safe_path_text(text):
        raise ValueError(f"{label} must be an absolute normalized text path")
    return text


def _existing_directory(value, label):
    """Return an absolute real directory path, rejecting symlinks and files."""
    path = Path(_path_text(value, label))
    try:
        info = path.lstat()
    except OSError as error:
        raise ValueError(f"{label} must be an existing directory: {path}") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"{label} must be a real directory: {path}")
    return path


def _valid_path_entry(entry):
    """Check one colon-separated PATH entry without allowing traversal."""
    if not entry or not os.path.isabs(entry):
        return False
    if os.path.normpath(entry) != entry:
        return False
    return not any(character in entry for character in BAD_PATH_CHARS)


def _validate_path_list(path):
    """Validate a colon-separated absolute search path without traversal."""
    if not isinstance(path, str) or not path:
        raise ValueError("PATH must be a non-empty string")
    if not all(_valid_path_entry(entry) for entry in path.split(":")):
        raise ValueError("PATH entries must be normalized absolute paths")
    return path


def _safe_locale(value):
    """Keep a conventional locale or fall back to a fixed UTF-8 locale."""
    if isinstance(value, str) and SAFE_LOCALE.fullmatch(value):
        return value
    return "C.UTF-8"


def _safe_term(value):
    """Keep a bounded safe terminal name or use a dumb terminal."""
    if isinstance(value, str) and SAFE_TERM.fullmatch(value):
        return value
    return "dumb"


def _scrub_options(options):
    """Validate the four accepted environment-scrubbing keywords."""
    unknown = set(options) - {"home", "tmp", "user", "path"}
    missing = {"home", "tmp", "user"} - set(options)
    if unknown:
        raise TypeError(f"unexpected scrub options: {sorted(unknown)}")
    if missing:
        raise TypeError(f"missing scrub options: {sorted(missing)}")
    user = options["user"]
    if not isinstance(user, str) or not SAFE_USER.fullmatch(user):
        raise ValueError("user must be a bounded safe account name")
    return (
        _path_text(options["home"], "home"),
        _path_text(options["tmp"], "tmp"),
        user,
        _validate_path_list(options.get("path", DEFAULT_PATH)),
    )


def scrub_environment(source, **options):
    """Return only controlled runtime variables; drop all host secrets."""
    if not isinstance(source, Mapping):
        raise TypeError("source environment must be a mapping")
    home_text, tmp_text, user, path_text = _scrub_options(options)
    locale = _safe_locale(source.get("LANG"))
    environment = {
        "HOME": home_text,
        "LANG": locale,
        "LC_ALL": locale,
        "LOGNAME": user,
        "PATH": path_text,
        "TERM": _safe_term(source.get("TERM")),
        "TMPDIR": tmp_text,
        "USER": user,
    }
    return dict(sorted(environment.items()))


def _bounded_linux_id(value, label):
    """Require a concrete bounded Linux UID or GID."""
    if type(value) is not int or not 0 <= value <= MAX_LINUX_ID:
        raise ValueError(f"{label} must be a bounded Linux ID")
    return value


def _operator_is_privileged(operator, is_root):
    """Resolve whether the caller can actually drop to a distinct UID."""
    if is_root is None:
        return operator == 0
    if type(is_root) is not bool:
        raise TypeError("is_root must be a bool")
    return is_root


def validate_identity(client_uid, client_gid, *, euid=None, is_root=None):
    """Require a distinct valid UID and a launcher that can actually drop to it."""
    client_uid = _bounded_linux_id(client_uid, "client_uid")
    _bounded_linux_id(client_gid, "client_gid")
    operator = _bounded_linux_id(
        os.geteuid() if euid is None else euid, "operator euid",
    )
    if client_uid == operator:
        raise PermissionError("client UID must differ from the operator UID")
    if not _operator_is_privileged(operator, is_root):
        raise PermissionError(
            "launching a distinct client UID requires root/CAP_SETUID or a user namespace"
        )


def rlimit_arguments(limits):
    """Translate validated limits into explicit soft and hard prlimit values."""
    if not isinstance(limits, IsolationLimits):
        raise TypeError("limits must be an IsolationLimits instance")
    return [
        f"--nofile={limits.nofile}:{limits.nofile}",
        f"--nproc={limits.nproc}:{limits.nproc}",
        f"--fsize={limits.fsize}:{limits.fsize}",
        f"--core={limits.core}:{limits.core}",
    ]


def _tool_candidate(name, tool_paths):
    """Read one tool path from an injected mapping or the process PATH."""
    if tool_paths is None:
        return shutil.which(name, path=TRUSTED_TOOL_PATH)
    if not isinstance(tool_paths, Mapping):
        raise TypeError("tool_paths must be a mapping")
    return tool_paths.get(name)


def _checked_tool(path, name):
    """Require an executable regular file for one resolved tool."""
    try:
        info = os.stat(path)
    except OSError as error:
        raise RuntimeError(f"required isolation tool cannot be used: {path}") from error
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
        raise RuntimeError(f"required isolation tool is not executable: {path}")
    return path


def _resolve_tool(name, tool_paths=None):
    """Resolve one executable to an absolute regular executable path."""
    candidate = _tool_candidate(name, tool_paths)
    if candidate is None:
        raise RuntimeError(f"required isolation tool not found: {name}")
    return _checked_tool(_path_text(candidate, name), name)


def _setpriv_has_option(setpriv_path, option):
    """Report whether setpriv's help advertises one required option."""
    try:
        result = subprocess.run(
            [setpriv_path, "--help"], capture_output=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and option in result.stdout


def _setpriv_has_landlock(setpriv_path):
    """Check that the installed util-linux setpriv advertises Landlock options."""
    return _setpriv_has_option(setpriv_path, b"--landlock-access")


def _append_landlock_rule(arguments, rights, path, require_exists=True):
    """Append one path-beneath rule, optionally skipping absent host paths."""
    if require_exists and not os.path.lexists(path):
        return
    arguments.extend(("--landlock-rule", f"path-beneath:{rights}:{path}"))


def _append_landlock_rules(arguments, rights, paths):
    """Append rules for each existing path in one fixed group."""
    for path in paths:
        _append_landlock_rule(arguments, rights, path)


def _append_landlock_read_only(arguments, read_only_paths):
    """Allow read-only access to each already validated state path."""
    for path in read_only_paths:
        rights = READ_ONLY_DIR_RIGHTS if path.is_dir() else "read-file"
        _append_landlock_rule(arguments, rights, str(path))


BWRAP_VISIBLE_ROOTS = (
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/dev",
)


def _visible_inside_bwrap(path):
    """Reject host symlinks whose resolved target is not bound into bubblewrap."""
    if not os.path.islink(path):
        return True
    target = os.path.realpath(path)
    return any(target == root or target.startswith(root + "/")
               for root in BWRAP_VISIBLE_ROOTS)


def _append_landlock_runtime(arguments, mapped_workspace=False):
    """Allow only runtime binaries, libraries, selected config and devices."""
    _append_landlock_rules(arguments, RUNTIME_DIR_RIGHTS, RUNTIME_LANDLOCK_DIRS)
    _append_landlock_rules(arguments, READ_ONLY_DIR_RIGHTS, RUNTIME_READ_ONLY_DIRS)
    files = RUNTIME_READ_FILES
    if mapped_workspace:
        files = tuple(path for path in files if _visible_inside_bwrap(path))
    _append_landlock_rules(arguments, "read-file", files)
    _append_landlock_rules(arguments, "read-file", DEVICE_FILES)
    _append_landlock_rules(arguments, "write-file", DEVICE_FILES)
    _append_landlock_rule(arguments, READ_ONLY_DIR_RIGHTS, "/proc")


def _landlock_arguments(work_dir, tmp_dir, read_only_paths, setpriv_path,
                        mapped_workspace=False):
    """Build a Landlock allowlist for host or mapped bubblewrap paths."""
    if not _setpriv_has_landlock(setpriv_path):
        raise RuntimeError("setpriv does not advertise required Landlock options")
    arguments = ["--landlock-access", "fs"]
    _append_landlock_runtime(arguments, mapped_workspace=mapped_workspace)
    exists = not mapped_workspace
    _append_landlock_rule(arguments, WORKSPACE_RIGHTS, str(work_dir), exists)
    if not tmp_dir.is_relative_to(work_dir):
        _append_landlock_rule(arguments, WORKSPACE_RIGHTS, str(tmp_dir), exists)
    _append_landlock_read_only(arguments, read_only_paths)
    return arguments


def _bwrap_environment_arguments(environment):
    """Render the scrubbed environment as explicit bubblewrap setenv arguments."""
    arguments = []
    for name, value in sorted(environment.items()):
        arguments.extend(("--setenv", name, value))
    return arguments


def _append_existing_ro_binds(arguments, directories):
    """Read-bind each existing runtime directory without following host homes."""
    for directory in directories:
        if os.path.isdir(directory):
            arguments.extend(("--ro-bind", directory, directory))


def _bwrap_view_arguments(work_dir, read_only_paths):
    """Build the read-only runtime plus explicitly writable workspace view."""
    if not os.path.isdir("/usr"):
        raise RuntimeError("bubblewrap launch requires /usr")
    arguments = ["--ro-bind", "/usr", "/usr"]
    _append_existing_ro_binds(arguments, RUNTIME_BWRAP_DIRS)
    if os.path.isdir("/etc"):
        arguments.extend(("--ro-bind", "/etc", "/etc"))
    # Bubblewrap mounts a private tmpfs here; this is not a host temp path.
    arguments.extend((
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"  # nosec B108
    ))
    if os.path.exists("/dev/fuse"):
        arguments.extend(("--dev-bind-try", "/dev/fuse", "/dev/fuse"))
    for path in read_only_paths:
        arguments.extend(("--ro-bind", str(path), str(path)))
    arguments.extend(("--bind", str(work_dir), "/workspace", "--chdir", "/workspace", "--"))
    return arguments


def _bwrap_network_flags(network):
    """Select isolated or shared network only after validating the mode."""
    if network == "isolated":
        return ["--unshare-net"]
    if network == "shared":
        return ["--share-net"]
    raise ValueError("network must be 'shared' or 'isolated'")


def _bubblewrap_arguments(bwrap, command, environment, work_dir, options):
    """Build a namespace and read-only runtime view; never bind host home."""
    arguments = [
        bwrap,
        "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts",
        *_bwrap_network_flags(options.network),
        "--die-with-parent", "--new-session", "--clearenv",
    ]
    arguments.extend(_bwrap_environment_arguments(environment))
    arguments.extend(_bwrap_view_arguments(work_dir, options.read_only_paths))
    arguments.extend(command)
    return arguments


def _valid_command_argument(argument):
    """Validate one literal argv entry without allowing NUL."""
    if not isinstance(argument, str) or not argument:
        raise ValueError("command arguments must be non-empty strings")
    if "\0" in argument:
        raise ValueError("command arguments cannot contain NUL")
    return argument


def validate_command(command):
    """Require an explicit argument vector without a shell string."""
    if isinstance(command, (str, bytes)) or not isinstance(command, Sequence):
        raise TypeError("command must be an argument sequence")
    if not command:
        raise ValueError("command cannot be empty")
    return tuple(_valid_command_argument(argument) for argument in command)


def _inside_workspace(path, work_dir, label):
    """Map a host path below work_dir into the sandboxed /workspace mount."""
    try:
        relative = path.relative_to(work_dir)
    except ValueError as error:
        raise ValueError(f"{label} must be inside work_dir") from error
    return Path("/workspace", *relative.parts) if relative.parts else Path("/workspace")


def _checked_read_only_path(raw_path):
    """Require one existing non-symlink bind source."""
    path = Path(_path_text(raw_path, "read_only_paths"))
    if path.is_symlink():
        raise ValueError(f"read-only bind cannot be a symlink: {path}")
    if not path.exists():
        raise ValueError(f"read-only bind must exist: {path}")
    return path


def _read_only_paths(value):
    """Validate read-only bind paths before any command is assembled."""
    if value is None or isinstance(value, (str, bytes)):
        raise TypeError("read_only_paths must be a sequence of paths")
    return tuple(_checked_read_only_path(raw_path) for raw_path in value)


def _validate_sandbox_network(sandbox, network):
    """Reject unknown sandbox/network combinations before building any command."""
    if sandbox not in {"bwrap", "setpriv"}:
        raise ValueError("sandbox must be 'bwrap' or 'setpriv'")
    if network not in {"shared", "isolated"}:
        raise ValueError("network must be 'shared' or 'isolated'")
    if sandbox == "setpriv" and network == "isolated":
        raise RuntimeError("network isolation requires the bwrap sandbox")


def _validate_landlock_combination(landlock, sandbox):
    """Validate the Landlock flag before composing it with either sandbox."""
    if type(landlock) is not bool:
        raise TypeError("landlock must be a bool")
    if sandbox not in {"setpriv", "bwrap"}:
        raise ValueError("sandbox must be 'bwrap' or 'setpriv'")


def _plan_layout(sandbox, network, landlock):
    """Validate sandbox, network, and whether a Landlock layer may be combined."""
    _validate_sandbox_network(sandbox, network)
    _validate_landlock_combination(landlock, sandbox)
    return sandbox, network, landlock


def _plan_limits(value):
    """Select and validate explicit or default resource limits."""
    limits = IsolationLimits() if value is None else value
    if not isinstance(limits, IsolationLimits):
        raise TypeError("limits must be an IsolationLimits instance")
    return limits


def _plan_tool_paths(value):
    """Validate an optional injected tool-path mapping."""
    if value is not None and not isinstance(value, Mapping):
        raise TypeError("tool_paths must be a mapping")
    return value


def _plan_environment(value):
    """Normalize an optional source environment mapping."""
    environment = {} if value is None else value
    if not isinstance(environment, Mapping):
        raise TypeError("environment must be a mapping")
    return environment


def _valid_extra_environment_key(key):
    """Report whether one launcher-owned environment name is bounded NERFS_*."""
    return isinstance(key, str) and SAFE_EXTRA_ENV.fullmatch(key) is not None


def _valid_extra_environment_value(value):
    """Report whether one pass-through value is printable and length-bounded."""
    if not isinstance(value, str) or len(value) > MAX_EXTRA_ENV_VALUE:
        return False
    return not any(
        ord(character) < 32 or ord(character) == 127 for character in value
    )


def _extra_environment_item(key, value):
    """Validate and return one NERFS_* key/value pair."""
    if not _valid_extra_environment_key(key):
        raise ValueError("extra_environment keys must be NERFS_* names")
    if not _valid_extra_environment_value(value):
        raise ValueError("extra_environment values must be bounded printable strings")
    return key, value


def _plan_extra_environment(value):
    """Validate the small trusted NERFS_* environment pass-through."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise TypeError("extra_environment must be a mapping")
    checked = dict(
        _extra_environment_item(key, item) for key, item in value.items()
    )
    return dict(sorted(checked.items()))


def _plan_seccomp_filter(value):
    """Validate one optional classic-BPF filter file before building a plan."""
    return None if value is None else seccomp.require_filter_file(value)


def _merge_extra_environment(environment, extra):
    """Add validated launcher-owned variables to the scrubbed environment."""
    merged = dict(environment)
    merged.update(extra)
    return dict(sorted(merged.items()))


def _parse_plan_options(settings, client_uid, client_gid):
    """Normalize optional launch-plan keywords and bind validated identities."""
    unknown = set(settings) - set(DEFAULT_PLAN_OPTIONS)
    if unknown:
        raise TypeError(f"unexpected launch plan options: {sorted(unknown)}")
    values = {**DEFAULT_PLAN_OPTIONS, **settings}
    sandbox, network, landlock = _plan_layout(
        values["sandbox"], values["network"], values["landlock"],
    )
    return _PlanOptions(
        identity=(client_uid, client_gid),
        environment=_plan_environment(values["environment"]),
        sandbox=sandbox,
        network=network,
        landlock=landlock,
        limits=_plan_limits(values["limits"]),
        tool_paths=_plan_tool_paths(values["tool_paths"]),
        read_only_paths=_read_only_paths(values["read_only_paths"]),
        seccomp_filter=_plan_seccomp_filter(values["seccomp_filter"]),
        extra_environment=_plan_extra_environment(values["extra_environment"]),
        user=values["user"],
    )


def _validated_workspace_paths(work_dir, home, tmp_dir):
    """Require real directories and keep HOME/TMPDIR inside writable work."""
    work = _existing_directory(work_dir, "work_dir")
    home_path = _existing_directory(home, "home")
    tmp_path = _existing_directory(tmp_dir, "tmp_dir")
    if not home_path.is_relative_to(work):
        raise ValueError("home must be inside work_dir")
    if not tmp_path.is_relative_to(work):
        raise ValueError("tmp_dir must be inside work_dir")
    return work, home_path, tmp_path


def _resolve_plan_tools(options):
    """Resolve mandatory wrappers and optional bubblewrap for the chosen mode."""
    tools = {
        "setpriv": _resolve_tool("setpriv", options.tool_paths),
        "prlimit": _resolve_tool("prlimit", options.tool_paths),
    }
    if options.sandbox == "bwrap":
        tools["bwrap"] = _resolve_tool("bwrap", options.tool_paths)
    return tools


def _bwrap_inner_command(argv, options, tools, inner_tmp):
    """Add Landlock and/or seccomp inside bubblewrap after namespace setup."""
    if not options.landlock and options.seccomp_filter is None:
        return list(argv)
    security = []
    if options.landlock:
        security.extend(_landlock_arguments(
            Path("/workspace"), inner_tmp, options.read_only_paths,
            tools["setpriv"], mapped_workspace=True,
        ))
    if options.seccomp_filter is not None:
        security.extend(("--seccomp-filter", str(options.seccomp_filter)))
    return [tools["setpriv"], "--no-new-privs", *security, "--", *argv]


def _plan_environment_and_prefix(argv, paths, options, tools):
    """Prepare scrubbed environment and the selected sandbox command prefix."""
    work, home, tmp_path = paths
    if options.sandbox == "bwrap":
        inner_home = _inside_workspace(home, work, "home")
        inner_tmp = _inside_workspace(tmp_path, work, "tmp_dir")
        environment = _merge_extra_environment(
            scrub_environment(
                options.environment, home=inner_home, tmp=inner_tmp, user=options.user,
            ),
            options.extra_environment,
        )
        command = _bwrap_inner_command(argv, options, tools, inner_tmp)
        prefix = _bubblewrap_arguments(tools["bwrap"], command, environment, work, options)
        return environment, prefix
    environment = _merge_extra_environment(
        scrub_environment(
            options.environment, home=home, tmp=tmp_path, user=options.user,
        ),
        options.extra_environment,
    )
    return environment, list(argv)


def _setting_extra_reads(filter_path, read_only_paths):
    """Allow an otherwise-outside seccomp filter to be opened under Landlock."""
    if filter_path is None:
        return ()
    if any(filter_path == path or filter_path.is_relative_to(path)
           for path in read_only_paths):
        return ()
    return (filter_path,)


def _identity_arguments(options, tools, work, tmp_path):
    """Build outer prlimit/setpriv wrappers; inner layers wait for bubblewrap."""
    identity = [
        tools["setpriv"],
        f"--reuid={options.identity[0]}",
        f"--regid={options.identity[1]}",
        "--clear-groups",
        "--no-new-privs",
        "--pdeathsig=kill",
    ]
    if options.sandbox == "setpriv" and options.landlock:
        identity.extend(_landlock_arguments(
            work, tmp_path, options.read_only_paths, tools["setpriv"]
        ))
        for path in _setting_extra_reads(options.seccomp_filter, options.read_only_paths):
            _append_landlock_rule(
                identity, "read-file", str(path), require_exists=False
            )
    if options.sandbox == "setpriv" and options.seccomp_filter is not None:
        identity.extend(("--seccomp-filter", str(options.seccomp_filter)))
    return [tools["prlimit"], *rlimit_arguments(options.limits), "--", *identity]


def _plan_mechanisms(options):
    """Describe requested layers without claiming kernel verification."""
    namespaces = (
        ["user", "ipc", "pid", "uts", *(["net"] if options.network == "isolated" else [])]
        if options.sandbox == "bwrap" else []
    )
    return {
        "identity_drop": (
            f"setpriv:uid={options.identity[0]}:gid={options.identity[1]}"
        ),
        "no_new_privs": "setpriv",
        "parent_death_signal": "setpriv:SIGKILL",
        "resource_limits": {
            "nofile": options.limits.nofile,
            "nproc": options.limits.nproc,
            "fsize": options.limits.fsize,
            "core": options.limits.core,
        },
        "sandbox": options.sandbox,
        "network": options.network if options.sandbox == "bwrap" else "shared(not isolated)",
        "filesystem": "bwrap-allowlist" if options.sandbox == "bwrap" else "host(shared)",
        "bwrap_namespaces": namespaces,
        "landlock": "setpriv-fs-allowlist" if options.landlock else "not_requested",
        "seccomp": "setpriv-filter" if options.seccomp_filter else "not_requested",
        "extra_environment_keys": sorted(options.extra_environment),
        "enforcement_verified": False,
    }


def _required_plan_settings(settings):
    """Extract the five mandatory identity and path keywords."""
    required = ("client_uid", "client_gid", "work_dir", "home", "tmp_dir")
    missing = [name for name in required if name not in settings]
    if missing:
        raise TypeError(f"missing launch plan settings: {missing}")
    values = dict(settings)
    return tuple(values.pop(name) for name in required), values


def _require_bwrap_filter_visible(options):
    """Require the filter to live under a read-only bind inside bubblewrap."""
    if options.sandbox != "bwrap" or options.seccomp_filter is None:
        return
    visible = any(
        options.seccomp_filter == path
        or options.seccomp_filter.is_relative_to(path)
        for path in options.read_only_paths
    )
    if not visible:
        raise ValueError(
            "seccomp_filter must be inside read_only_paths for bubblewrap"
        )


def build_launch_plan(command, **settings):
    """Construct a fail-closed command, environment and audit summary.

    Required keywords are client_uid, client_gid, work_dir, home and tmp_dir.
    Optional keywords are environment, sandbox, network, landlock, limits,
    tool_paths, read_only_paths, seccomp_filter, extra_environment and user.
    """
    (client_uid, client_gid, work_dir, home, tmp_dir), extras = (
        _required_plan_settings(settings)
    )
    validate_identity(client_uid, client_gid)
    argv = validate_command(command)
    options = _parse_plan_options(extras, client_uid, client_gid)
    work, home_path, tmp_path = _validated_workspace_paths(work_dir, home, tmp_dir)
    _require_bwrap_filter_visible(options)
    tools = _resolve_plan_tools(options)
    environment, prefix = _plan_environment_and_prefix(
        argv, (work, home_path, tmp_path), options, tools,
    )
    wrappers = _identity_arguments(options, tools, work, tmp_path)
    return IsolationPlan(
        tuple(wrappers + prefix),
        environment,
        _plan_mechanisms(options),
        work,
        tmp_path,
    )


def detect_tools(tool_paths=None):
    """Report local tool availability and Landlock option support without claims."""
    report = {}
    for name in ("setpriv", "prlimit", "bwrap"):
        try:
            path = _resolve_tool(name, tool_paths)
        except RuntimeError as error:
            report[name] = {"available": False, "detail": str(error)}
            continue
        detail = {"available": True, "path": path}
        if name == "setpriv":
            detail["landlock_options"] = _setpriv_has_landlock(path)
            detail["seccomp_options"] = _setpriv_has_option(path, b"--seccomp-filter")
        try:
            result = subprocess.run(
                [path, "--version"], capture_output=True, text=True, timeout=5, check=False,
            )
            detail["version"] = (result.stdout or result.stderr).strip().splitlines()[0]
        except (OSError, subprocess.TimeoutExpired, IndexError):
            detail["version"] = None
        report[name] = detail
    return report


def run_isolated(plan, *, input_bytes=None, capture=False, timeout=None):
    """Execute one plan without a shell and clean up its process on timeout."""
    if not isinstance(plan, IsolationPlan):
        raise TypeError("plan must be an IsolationPlan")
    if input_bytes is not None and not isinstance(input_bytes, bytes):
        raise TypeError("input_bytes must be bytes")
    process = subprocess.Popen(
        plan.command,
        stdin=subprocess.PIPE if input_bytes is not None else None,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        env=plan.environment,
        close_fds=True,
    )
    try:
        stdout, stderr = process.communicate(input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.communicate()
        raise IsolationTimeout("isolated child exceeded its wait budget") from error
    return subprocess.CompletedProcess(plan.command, process.returncode, stdout, stderr)
