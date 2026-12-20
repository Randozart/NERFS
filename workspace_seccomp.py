# SPDX-License-Identifier: GPL-2.0-only
"""Build classic-BPF seccomp filters for the workspace child process."""

import errno
import os
import platform
import stat
import struct
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

BPF_LD_W_ABS = 0x20
BPF_JMP_JEQ_K = 0x15
BPF_JMP_JSET_K = 0x45
BPF_RET_K = 0x06

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7
X32_SYSCALL_BIT = 0x40000000
SECCOMP_DATA_NR_OFFSET = 0
SECCOMP_DATA_ARCH_OFFSET = 4
SECCOMP_DATA_ARG0_LOW_OFFSET = 16

CLONE_NAMESPACE_MASK = (
    0x00000080  # CLONE_NEWTIME
    | 0x00020000  # CLONE_NEWNS
    | 0x02000000  # CLONE_NEWCGROUP
    | 0x04000000  # CLONE_NEWUTS
    | 0x08000000  # CLONE_NEWIPC
    | 0x10000000  # CLONE_NEWUSER
    | 0x20000000  # CLONE_NEWPID
    | 0x40000000  # CLONE_NEWNET
)
FILTER_MAX_BYTES = 65536
FILTER_INSTRUCTION_SIZE = 8


class SeccompError(RuntimeError):
    """A seccomp policy or filter file could not be built or used safely."""


@dataclass(frozen=True)
class _Architecture:
    """Syscall numbers and architecture audit token for one ABI."""

    audit_arch: int
    syscalls: Mapping


_X86_64_SYSCALLS = MappingProxyType({
    "clone": 56,
    "ptrace": 101,
    "vhangup": 153,
    "modify_ldt": 154,
    "pivot_root": 155,
    "chroot": 161,
    "acct": 163,
    "settimeofday": 164,
    "mount": 165,
    "umount2": 166,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "sethostname": 170,
    "setdomainname": 171,
    "iopl": 172,
    "ioperm": 173,
    "init_module": 175,
    "delete_module": 176,
    "quotactl": 179,
    "clock_settime": 227,
    "kexec_load": 246,
    "add_key": 248,
    "request_key": 249,
    "keyctl": 250,
    "unshare": 272,
    "perf_event_open": 298,
    "name_to_handle_at": 303,
    "open_by_handle_at": 304,
    "setns": 308,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "finit_module": 313,
    "kexec_file_load": 320,
    "bpf": 321,
    "userfaultfd": 323,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "clone3": 435,
    "mount_setattr": 442,
})

_AARCH64_SYSCALLS = MappingProxyType({
    "umount2": 39,
    "mount": 40,
    "pivot_root": 41,
    "chroot": 51,
    "vhangup": 58,
    "quotactl": 60,
    "acct": 89,
    "unshare": 97,
    "kexec_load": 104,
    "init_module": 105,
    "delete_module": 106,
    "clock_settime": 112,
    "ptrace": 117,
    "reboot": 142,
    "sethostname": 161,
    "setdomainname": 162,
    "settimeofday": 170,
    "add_key": 217,
    "request_key": 218,
    "keyctl": 219,
    "clone": 220,
    "swapon": 224,
    "swapoff": 225,
    "perf_event_open": 241,
    "name_to_handle_at": 264,
    "open_by_handle_at": 265,
    "setns": 268,
    "process_vm_readv": 270,
    "process_vm_writev": 271,
    "finit_module": 273,
    "bpf": 280,
    "userfaultfd": 282,
    "kexec_file_load": 294,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "clone3": 435,
    "mount_setattr": 442,
})

_ARCHITECTURES = {
    "x86_64": _Architecture(AUDIT_ARCH_X86_64, _X86_64_SYSCALLS),
    "amd64": _Architecture(AUDIT_ARCH_X86_64, _X86_64_SYSCALLS),
    "aarch64": _Architecture(AUDIT_ARCH_AARCH64, _AARCH64_SYSCALLS),
    "arm64": _Architecture(AUDIT_ARCH_AARCH64, _AARCH64_SYSCALLS),
}


class _FilterBuilder:
    """Small assembler for classic BPF with label-resolved jumps."""

    def __init__(self):
        """Start an empty instruction array and label table."""
        self.instructions = []
        self.labels = {}
        self.pending = []

    def label(self, name):
        """Bind one label to the next instruction index."""
        if name in self.labels:
            raise SeccompError(f"duplicate filter label: {name}")
        self.labels[name] = len(self.instructions)

    def emit(self, code, k=0):
        """Append one non-branching instruction."""
        self.instructions.append([code, 0, 0, k])

    def branch(self, code, k, true_label=None, false_label=None):
        """Append one conditional jump whose targets are resolved later."""
        index = len(self.instructions)
        self.instructions.append([code, 0, 0, k])
        self.pending.append((index, true_label, false_label))

    def finish(self):
        """Resolve labels and return packed classic-BPF records."""
        for index, true_label, false_label in self.pending:
            base = index + 1
            jt = self._offset(base, true_label)
            jf = self._offset(base, false_label)
            if not 0 <= jt <= 255 or not 0 <= jf <= 255:
                raise SeccompError("seccomp filter jump exceeds classic-BPF bounds")
            self.instructions[index][1] = jt
            self.instructions[index][2] = jf
        return b"".join(
            struct.pack("<HBBI", code, jt, jf, k)
            for code, jt, jf, k in self.instructions
        )

    def _offset(self, base, label):
        """Resolve one optional label relative to the next instruction."""
        if label is None:
            return 0
        if label not in self.labels:
            raise SeccompError(f"unknown filter label: {label}")
        return self.labels[label] - base


def _selected_arch(arch):
    """Resolve and validate one supported seccomp architecture."""
    name = platform.machine() if arch is None else arch
    if not isinstance(name, str) or not name:
        raise SeccompError("seccomp architecture must be a non-empty string")
    selected = _ARCHITECTURES.get(name.lower())
    if selected is None:
        raise SeccompError(f"unsupported seccomp architecture: {name}")
    return selected


def denied_syscalls(arch=None):
    """Return the syscall names restricted by the selected architecture policy."""
    policy = _selected_arch(arch)
    return tuple(policy.syscalls.keys()) + ("clone(namespace flags)",)


def syscall_number(name, arch=None):
    """Return one architecture-specific syscall number for policy-aware callers."""
    if not isinstance(name, str):
        raise TypeError("syscall name must be a string")
    policy = _selected_arch(arch)
    number = policy.syscalls.get(name)
    if number is None:
        raise SeccompError(f"unknown syscall name: {name}")
    return number


def _emit_arch_check(builder, policy):
    """Reject syscalls from a different ABI before consulting syscall numbers."""
    builder.emit(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET)
    builder.branch(BPF_JMP_JEQ_K, policy.audit_arch, false_label="deny_eperm")
    builder.emit(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET)


def _emit_x32_check(builder, policy):
    """Reject x32 syscall aliases that share x86_64's audit architecture token."""
    if policy.audit_arch == AUDIT_ARCH_X86_64:
        builder.branch(
            BPF_JMP_JSET_K, X32_SYSCALL_BIT, true_label="deny_eperm"
        )


def _emit_denied_calls(builder, policy):
    """Emit equality checks for the fixed syscall deny list."""
    for name, number in policy.syscalls.items():
        if name in {"clone", "clone3"}:
            continue
        builder.branch(BPF_JMP_JEQ_K, number, true_label="deny_eperm")


def _emit_clone_checks(builder, policy):
    """Allow ordinary processes/threads while denying namespace-creating clone."""
    clone = policy.syscalls["clone"]
    clone3 = policy.syscalls["clone3"]
    builder.branch(BPF_JMP_JEQ_K, clone, false_label="clone_done")
    builder.emit(BPF_LD_W_ABS, SECCOMP_DATA_ARG0_LOW_OFFSET)
    builder.branch(BPF_JMP_JSET_K, CLONE_NAMESPACE_MASK, true_label="deny_eperm",
                   false_label="allow")
    builder.label("clone_done")
    builder.branch(BPF_JMP_JEQ_K, clone3, true_label="deny_enosys",
                   false_label="allow")


def build_filter(arch=None):
    """Return one complete classic-BPF filter for setpriv --seccomp-filter."""
    policy = _selected_arch(arch)
    builder = _FilterBuilder()
    _emit_arch_check(builder, policy)
    _emit_x32_check(builder, policy)
    _emit_denied_calls(builder, policy)
    _emit_clone_checks(builder, policy)
    builder.label("allow")
    builder.emit(BPF_RET_K, SECCOMP_RET_ALLOW)
    builder.label("deny_eperm")
    builder.emit(BPF_RET_K, SECCOMP_RET_ERRNO | errno.EPERM)
    builder.label("deny_enosys")
    builder.emit(BPF_RET_K, SECCOMP_RET_ERRNO | errno.ENOSYS)
    return builder.finish()


def _has_path_control(text):
    """Report whether one path contains NUL, carriage return or newline."""
    return any(character in text for character in "\0\r\n")


def _safe_filter_path(text):
    """Report whether one text path is absolute, normalized and unescaped."""
    return (
        bool(text)
        and not _has_path_control(text)
        and os.path.isabs(text)
        and os.path.normpath(text) == text
    )


def _text_path(value, label):
    """Validate one absolute normalized filter path without control bytes."""
    try:
        text = os.fspath(value)
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error
    if not isinstance(text, str):
        raise TypeError(f"{label} must be a text path")
    if not _safe_filter_path(text):
        raise ValueError(f"{label} must be an absolute normalized path")
    return text


def _require_filter_parent(parent):
    """Require the filter destination's parent to be a real directory."""
    try:
        parent_info = parent.lstat()
    except OSError as error:
        raise SeccompError(f"filter parent directory is unavailable: {parent}") from error
    if not stat.S_ISDIR(parent_info.st_mode):
        raise SeccompError("filter parent must be a real directory")


def _require_replaceable_filter(destination):
    """Refuse symlinks, directories and files owned by another account."""
    if not os.path.lexists(destination):
        return
    try:
        info = destination.lstat()
    except OSError as error:
        raise SeccompError("filter destination cannot be inspected") from error
    if not stat.S_ISREG(info.st_mode):
        raise SeccompError("filter destination must be a regular file")
    if info.st_uid != os.geteuid():
        raise SeccompError("filter destination must be owned by the operator")


def _check_filter_destination(destination):
    """Require a real parent and a non-symlink owner-owned destination."""
    _require_filter_parent(destination.parent)
    _require_replaceable_filter(destination)


def _valid_filter_mode(mode):
    """Reject writable-by-others filter files and require owner read access."""
    if type(mode) is not int or mode < 0 or mode > 0o777:
        raise ValueError("filter mode must be a Unix permission mode")
    if mode & 0o022 or not mode & 0o400:
        raise ValueError("filter mode must be owner-readable and not group/world writable")
    return mode


def write_filter(path, arch=None, mode=0o644):
    """Atomically publish one filter file with strict ownership and modes."""
    destination = Path(_text_path(path, "filter path"))
    _valid_filter_mode(mode)
    _check_filter_destination(destination)
    data = build_filter(arch)
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=".nerfs-seccomp-", dir=str(destination.parent)
        )
        temporary = Path(name)
        try:
            os.fchmod(descriptor, mode)
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, destination)
        temporary = None
    except OSError as error:
        raise SeccompError("seccomp filter could not be written") from error
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    return destination


def _filter_file_info(path):
    """Read filter file metadata without following symlinks."""
    try:
        return path.lstat()
    except OSError as error:
        raise ValueError(f"seccomp_filter must be an existing file: {path}") from error


def _regular_filter_file(info):
    """Report whether metadata describes a regular non-symlink file."""
    if stat.S_ISLNK(info.st_mode):
        return False
    return stat.S_ISREG(info.st_mode)


def _filter_file_not_writable_by_peers(info):
    """Report whether group and other lack write permission."""
    return not info.st_mode & 0o022


def _filter_file_size_valid(info):
    """Report whether the filter size is non-empty, bounded and record-aligned."""
    if not 0 < info.st_size <= FILTER_MAX_BYTES:
        return False
    return info.st_size % FILTER_INSTRUCTION_SIZE == 0


def require_filter_file(value):
    """Validate an existing regular classic-BPF filter file."""
    path = Path(_text_path(value, "seccomp_filter"))
    info = _filter_file_info(path)
    if not _regular_filter_file(info):
        raise ValueError("seccomp_filter must be a regular non-symlink file")
    if not _filter_file_not_writable_by_peers(info):
        raise ValueError("seccomp_filter must not be group/world writable")
    if not _filter_file_size_valid(info):
        raise ValueError("seccomp_filter size is out of bounds")
    return path
