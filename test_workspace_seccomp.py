# SPDX-License-Identifier: GPL-2.0-only
"""Exercise classic-BPF seccomp generation, validation and kernel enforcement."""

import errno
import os
import platform
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from itertools import product
from pathlib import Path

import workspace_seccomp as seccomp

REQUIRED_DENIALS = frozenset({
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "swapon",
    "swapoff",
    "settimeofday",
    "clock_settime",
    "sethostname",
    "setdomainname",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
    "setns",
    "unshare",
    "name_to_handle_at",
    "open_by_handle_at",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "vhangup",
    "clone",
    "clone3",
})


def seccomp_data(arch, number, *arguments):
    """Pack one linux seccomp_data record for the test BPF evaluator."""
    padded = tuple(arguments) + (0,) * (6 - len(arguments))
    return struct.pack("<IIQ", number, arch, 0) + struct.pack("<6Q", *padded)


def _bpf_branch_taken(code, accumulator, k):
    """Evaluate one conditional classic-BPF branch against the accumulator."""
    if code == seccomp.BPF_JMP_JEQ_K:
        return accumulator == k
    if code == seccomp.BPF_JMP_JSET_K:
        return bool(accumulator & k)
    raise AssertionError(f"unexpected BPF branch opcode: {code:#x}")


def _evaluate_instruction(instruction, data, accumulator, pc):
    """Execute one load, branch or return instruction."""
    code, jump_true, jump_false, k = instruction
    if code == seccomp.BPF_LD_W_ABS:
        return struct.unpack_from("<I", data, k)[0], pc + 1
    if code == seccomp.BPF_RET_K:
        return None, k
    offset = (
        jump_true if _bpf_branch_taken(code, accumulator, k) else jump_false
    )
    return accumulator, pc + 1 + offset


def evaluate_filter(program, data):
    """Interpret the small classic-BPF subset emitted by workspace_seccomp."""
    instructions = list(struct.iter_unpack("<HBBI", program))
    accumulator = 0
    pc = 0
    while True:
        if pc >= len(instructions):
            raise AssertionError("BPF program fell off the end")
        accumulator, pc = _evaluate_instruction(
            instructions[pc], data, accumulator, pc
        )
        if accumulator is None:
            return pc


class SeccompPolicyTests(unittest.TestCase):
    """Check policy coverage and architecture-specific syscall lookup."""

    def test_denied_syscalls_cover_required_escape_surface(self):
        """Expose every dangerous operation plus clone namespace filtering."""
        for arch in ("x86_64", "aarch64"):
            denied = set(seccomp.denied_syscalls(arch))
            required = set(REQUIRED_DENIALS)
            if arch == "x86_64":
                required.update({"modify_ldt", "iopl", "ioperm"})
            self.assertTrue(required.issubset(denied), arch)
            self.assertIn("clone(namespace flags)", denied)
        self.assertEqual(
            seccomp.denied_syscalls("amd64"), seccomp.denied_syscalls("x86_64")
        )
        self.assertEqual(
            seccomp.denied_syscalls("arm64"), seccomp.denied_syscalls("aarch64")
        )
        with self.assertRaises(seccomp.SeccompError):
            seccomp.denied_syscalls("riscv64")
        with self.assertRaises(seccomp.SeccompError):
            seccomp.denied_syscalls("")

    def test_syscall_number_rejects_unknown_and_bad_inputs(self):
        """Resolve reserved syscall numbers and fail closed on bad names."""
        self.assertEqual(seccomp.syscall_number("ptrace", "x86_64"), 101)
        self.assertEqual(seccomp.syscall_number("mount", "x86_64"), 165)
        self.assertEqual(seccomp.syscall_number("clone", "x86_64"), 56)
        self.assertEqual(seccomp.syscall_number("clone3", "x86_64"), 435)
        self.assertEqual(seccomp.syscall_number("ptrace", "aarch64"), 117)
        self.assertEqual(seccomp.syscall_number("mount", "aarch64"), 40)
        self.assertEqual(seccomp.syscall_number("clone", "aarch64"), 220)
        self.assertEqual(seccomp.syscall_number("clone3", "aarch64"), 435)
        with self.assertRaises(TypeError):
            seccomp.syscall_number(101, "x86_64")
        with self.assertRaises(seccomp.SeccompError):
            seccomp.syscall_number("not_a_syscall", "x86_64")
        with self.assertRaises(seccomp.SeccompError):
            seccomp.syscall_number("ptrace", "riscv64")


class SeccompFilterTests(unittest.TestCase):
    """Validate generated filters, path handling and file publication."""

    def setUp(self):
        """Create one operator-owned scratch directory per test."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_build_filter_emits_packed_classic_bpf_records(self):
        """Emit bounded record-aligned programs ending in explicit actions."""
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                data = seccomp.build_filter(arch)
                self.assertGreater(len(data), 0)
                self.assertEqual(len(data) % seccomp.FILTER_INSTRUCTION_SIZE, 0)
                self.assertLessEqual(len(data), seccomp.FILTER_MAX_BYTES)
                records = list(struct.iter_unpack("<HBBI", data))
                self.assertEqual(records[0][0], seccomp.BPF_LD_W_ABS)
                self.assertEqual(records[0][3], seccomp.SECCOMP_DATA_ARCH_OFFSET)
                self.assertEqual(records[-3][0], seccomp.BPF_RET_K)
                self.assertEqual(records[-3][3], seccomp.SECCOMP_RET_ALLOW)
                self.assertEqual(records[-2][0], seccomp.BPF_RET_K)
                self.assertEqual(
                    records[-2][3], seccomp.SECCOMP_RET_ERRNO | errno.EPERM
                )
                self.assertEqual(records[-1][0], seccomp.BPF_RET_K)
                self.assertEqual(
                    records[-1][3], seccomp.SECCOMP_RET_ERRNO | errno.ENOSYS
                )
                self.assertNotIn(
                    seccomp.SECCOMP_RET_KILL_PROCESS,
                    {record[3] for record in records},
                )
        self.assertEqual(
            seccomp.build_filter("x86_64"), seccomp.build_filter("amd64")
        )
        self.assertEqual(
            seccomp.build_filter("aarch64"), seccomp.build_filter("arm64")
        )
        with self.assertRaises(seccomp.SeccompError):
            seccomp.build_filter("riscv64")

    def test_x86_filter_allows_normal_calls_and_denies_escape_syscalls(self):
        """Allow ordinary x86_64 calls while rejecting the deny list and clone flags."""
        ret_allow = seccomp.SECCOMP_RET_ALLOW
        ret_eperm = seccomp.SECCOMP_RET_ERRNO | errno.EPERM
        ret_enosys = seccomp.SECCOMP_RET_ERRNO | errno.ENOSYS
        program = seccomp.build_filter("x86_64")
        arch = seccomp.AUDIT_ARCH_X86_64
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 39)), ret_allow
        )
        for name in seccomp.denied_syscalls("x86_64"):
            if name in {"clone", "clone3", "clone(namespace flags)"}:
                continue
            number = seccomp.syscall_number(name, "x86_64")
            with self.subTest(syscall=name):
                self.assertEqual(
                    evaluate_filter(program, seccomp_data(arch, number)), ret_eperm
                )
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 56, 0)), ret_allow
        )
        self.assertEqual(
            evaluate_filter(
                program, seccomp_data(arch, 56, seccomp.CLONE_NAMESPACE_MASK)
            ),
            ret_eperm,
        )
        self.assertEqual(
            evaluate_filter(
                program, seccomp_data(arch, 56, 0x00000100 | 0x00010000)
            ),
            ret_allow,
        )
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 435)), ret_enosys
        )

    def test_filter_rejects_every_clone_namespace_flag(self):
        """Reject each CLONE_NEW* bit instead of only the aggregate mask."""
        namespace_flags = (
            0x00000080,  # CLONE_NEWTIME
            0x00020000,  # CLONE_NEWNS
            0x02000000,  # CLONE_NEWCGROUP
            0x04000000,  # CLONE_NEWUTS
            0x08000000,  # CLONE_NEWIPC
            0x10000000,  # CLONE_NEWUSER
            0x20000000,  # CLONE_NEWPID
            0x40000000,  # CLONE_NEWNET
        )
        ret_eperm = seccomp.SECCOMP_RET_ERRNO | errno.EPERM
        architectures = (
            ("x86_64", seccomp.AUDIT_ARCH_X86_64, 56),
            ("aarch64", seccomp.AUDIT_ARCH_AARCH64, 220),
        )
        cases = product(architectures, namespace_flags)
        for (arch, audit_arch, clone_number), flag in cases:
            program = seccomp.build_filter(arch)
            with self.subTest(arch=arch, flag=hex(flag)):
                self.assertEqual(
                    evaluate_filter(
                        program, seccomp_data(audit_arch, clone_number, flag)
                    ),
                    ret_eperm,
                )

    def test_filter_rejects_foreign_abis_and_x32_syscall_aliases(self):
        """Reject other audit tokens and x32 numbers that share x86_64's token."""
        ret_eperm = seccomp.SECCOMP_RET_ERRNO | errno.EPERM
        program = seccomp.build_filter("x86_64")
        arch = seccomp.AUDIT_ARCH_X86_64
        self.assertEqual(
            evaluate_filter(
                program, seccomp_data(seccomp.AUDIT_ARCH_AARCH64, 117)
            ),
            ret_eperm,
        )
        for number in (
            seccomp.X32_SYSCALL_BIT | 39,
            seccomp.X32_SYSCALL_BIT | 101,
        ):
            with self.subTest(number=number):
                self.assertEqual(
                    evaluate_filter(program, seccomp_data(arch, number)), ret_eperm
                )

    def test_aarch64_filter_applies_policy_and_clone_rules(self):
        """Allow normal calls and restrict escape syscalls on the aarch64 ABI."""
        ret_allow = seccomp.SECCOMP_RET_ALLOW
        ret_eperm = seccomp.SECCOMP_RET_ERRNO | errno.EPERM
        ret_enosys = seccomp.SECCOMP_RET_ERRNO | errno.ENOSYS
        program = seccomp.build_filter("aarch64")
        arch = seccomp.AUDIT_ARCH_AARCH64
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 172)), ret_allow
        )
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 117)), ret_eperm
        )
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 220, 0)), ret_allow
        )
        self.assertEqual(
            evaluate_filter(
                program, seccomp_data(arch, 220, seccomp.CLONE_NAMESPACE_MASK)
            ),
            ret_eperm,
        )
        self.assertEqual(
            evaluate_filter(program, seccomp_data(arch, 435)), ret_enosys
        )

    def test_write_filter_publishes_owned_regular_file_atomically(self):
        """Write exact records with safe modes and refuse symlink destinations."""
        target = self.root / "filter.bpf"
        returned = seccomp.write_filter(target, "x86_64", mode=0o644)
        self.assertEqual(returned, target)
        self.assertEqual(target.read_bytes(), seccomp.build_filter("x86_64"))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertEqual(list(self.root.glob(".nerfs-seccomp-*")), [])
        seccomp.write_filter(target, "aarch64", mode=0o640)
        self.assertEqual(target.read_bytes(), seccomp.build_filter("aarch64"))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
        for mode in (0o666, 0o664, 0o646, 0o200, -1, 0o1000, True):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                seccomp.write_filter(self.root / "bad.bpf", mode=mode)
        for path in (
            "relative.bpf",
            str(self.root / "sub" / ".." / "filter.bpf"),
            str(self.root) + "/bad\0name",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                seccomp.write_filter(path)
        with self.assertRaises(TypeError):
            seccomp.write_filter(os.fsencode(target))
        with self.assertRaises(seccomp.SeccompError):
            seccomp.write_filter(self.root / "missing" / "filter.bpf")
        with self.assertRaises(seccomp.SeccompError):
            seccomp.write_filter(self.root)
        protected = self.root / "protected.bpf"
        protected.write_text("keep")
        link = self.root / "link.bpf"
        link.symlink_to(protected)
        with self.assertRaises(seccomp.SeccompError):
            seccomp.write_filter(link)
        self.assertTrue(link.is_symlink())
        self.assertEqual(protected.read_text(), "keep")

    def test_require_filter_file_rejects_unsafe_or_malformed_files(self):
        """Accept only absolute, regular, bounded, non-group/world-writable files."""
        valid = seccomp.write_filter(self.root / "valid.bpf", "x86_64")
        self.assertEqual(seccomp.require_filter_file(valid), valid)
        self.assertEqual(seccomp.require_filter_file(str(valid)), valid)
        cases = {}
        missing = self.root / "missing.bpf"
        cases["missing"] = missing
        directory = self.root / "directory.bpf"
        directory.mkdir()
        cases["directory"] = directory
        symlink = self.root / "symlink.bpf"
        symlink.symlink_to(valid)
        cases["symlink"] = symlink
        empty = self.root / "empty.bpf"
        empty.write_bytes(b"")
        cases["empty"] = empty
        short = self.root / "short.bpf"
        short.write_bytes(b"1234567")
        cases["short"] = short
        oversized = self.root / "oversized.bpf"
        oversized.write_bytes(b"\0" * (seccomp.FILTER_MAX_BYTES + 8))
        cases["oversized"] = oversized
        group_writable = self.root / "group-writable.bpf"
        group_writable.write_bytes(seccomp.build_filter("x86_64"))
        group_writable.chmod(0o664)
        cases["group_writable"] = group_writable
        world_writable = self.root / "world-writable.bpf"
        world_writable.write_bytes(seccomp.build_filter("x86_64"))
        world_writable.chmod(0o646)
        cases["world_writable"] = world_writable
        for name, path in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                seccomp.require_filter_file(path)
        for path in (
            "relative.bpf",
            str(self.root / "sub" / ".." / "valid.bpf"),
            str(self.root) + "/bad\0name",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                seccomp.require_filter_file(path)
        with self.assertRaises(TypeError):
            seccomp.require_filter_file(os.fsencode(valid))


def kernel_probe_script(numbers):
    """Build the child program that checks normal work and denied syscalls."""
    return "\n".join([
        "import ctypes, errno, os, subprocess, threading",
        "libc = ctypes.CDLL(None, use_errno=True)",
        "libc.syscall.restype = ctypes.c_long",
        "def raw(number, *args):",
        "    ctypes.set_errno(0)",
        "    result = libc.syscall(",
        "        ctypes.c_long(number),",
        "        *(ctypes.c_long(value) for value in args),",
        "    )",
        "    return result, ctypes.get_errno()",
        "def check(condition, label):",
        "    if not condition:",
        "        raise SystemExit(label)",
        f"check(raw({numbers['ptrace']}, 0, 0, 0, 0) == (-1, errno.EPERM), 'ptrace')",
        f"check(raw({numbers['mount']}, 0, 0, 0, 0, 0) == (-1, errno.EPERM), 'mount')",
        f"check(raw({numbers['unshare']}, 0x10000000) == (-1, errno.EPERM), 'unshare')",
        f"check(raw({numbers['clone']}, 0x10000000, 0, 0, 0, 0) == (-1, errno.EPERM), 'clone')",
        f"check(raw({numbers['clone3']}, 0, 0) == (-1, errno.ENOSYS), 'clone3')",
        "check(subprocess.run(['/bin/true'], check=False).returncode == 0, 'child')",
        "seen = []",
        "thread = threading.Thread(target=lambda: seen.append(True))",
        "thread.start()",
        "thread.join()",
        "check(seen == [True], 'thread')",
        "check(os.getpid() > 0, 'pid')",
        "print('OK')",
    ])


class SeccompKernelTests(unittest.TestCase):
    """Observe the installed kernel applying the generated filter."""

    def setUp(self):
        """Create one scratch directory and locate setpriv."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.setpriv = shutil.which("setpriv")
        self.arch = platform.machine().lower()

    def test_setpriv_applies_filter_to_real_child_process(self):
        """Allow normal work while denying ptrace, mounts and namespace syscalls."""
        if not self.setpriv:
            self.skipTest("setpriv is unavailable")
        if self.arch not in {"x86_64", "aarch64"}:
            self.skipTest(f"unsupported seccomp test arch: {self.arch}")
        help_result = subprocess.run(
            [self.setpriv, "--help"], capture_output=True, text=True, timeout=5,
            check=False,
        )
        if "--seccomp-filter" not in help_result.stdout:
            self.skipTest("setpriv does not advertise --seccomp-filter")
        numbers = {
            name: seccomp.syscall_number(name, self.arch)
            for name in ("ptrace", "mount", "unshare", "clone", "clone3")
        }
        filter_path = seccomp.write_filter(
            self.root / "filter.bpf", self.arch, mode=0o644
        )
        script = kernel_probe_script(numbers)
        result = subprocess.run(
            [
                self.setpriv,
                "--no-new-privs",
                "--seccomp-filter",
                str(filter_path),
                "--",
                sys.executable,
                "-B",
                "-c",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if result.returncode != 0 and "seccomp" in result.stderr.lower():
            self.skipTest(f"kernel seccomp unavailable: {result.stderr.strip()}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
