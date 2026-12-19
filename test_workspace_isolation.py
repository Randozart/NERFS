# SPDX-License-Identifier: GPL-2.0-only
"""Exercise fail-closed isolation plans and their real Linux mechanisms."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import workspace_isolation as isolation


def without_identity_drop(command, setpriv):
    """Drop only UID-switch options so current-user tests can reach Landlock."""
    kept = []
    index = command.index(setpriv) + 1
    while index < len(command) and command[index] != "--":
        argument = command[index]
        if not (
            argument.startswith(("--reuid=", "--regid="))
            or argument == "--clear-groups"
        ):
            kept.append(argument)
        index += 1
    return [setpriv, *kept, *command[index:]]


class IsolationPlanTests(unittest.TestCase):
    """Check environment scrubbing, command composition and kernel boundaries."""

    def setUp(self):
        """Create an operator-owned workspace tree and locate local tools."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root.chmod(0o711)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.tmp = self.work / ".tmp"
        self.tmp.mkdir(mode=0o700)
        self.tools = {}
        for name in ("setpriv", "prlimit", "bwrap"):
            path = shutil.which(name)
            if path:
                self.tools[name] = path

    def build(self, command, **options):
        """Build a plan as though a privileged launcher were running."""
        settings = {
            "sandbox": "bwrap",
            "network": "shared",
            "landlock": False,
            "environment": None,
            "read_only_paths": (),
        }
        settings.update(options)
        with mock.patch("workspace_isolation.os.geteuid", return_value=0):
            return isolation.build_launch_plan(
                command,
                client_uid=1,
                client_gid=1,
                work_dir=self.work,
                home=self.work,
                tmp_dir=self.tmp,
                tool_paths=self.tools,
                **settings,
            )

    def test_scrub_environment_drops_host_secrets_and_bad_formats(self):
        """Allow only controlled locale, terminal and session paths."""
        home = self.root / "home"
        tmp = self.root / "tmp"
        source = {
            "LANG": "nl_NL.UTF-8",
            "TERM": "xterm-256color",
            "LD_PRELOAD": "/nonexistent/evil.so",
            "PYTHONPATH": "/nonexistent/evil",
            "SSH_AUTH_SOCK": "/nonexistent/agent",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "HOME": "/home/operator",
            "PATH": "/nonexistent/evil:/bin",
            "USER": "root",
            "LC_ALL": "evil",
        }
        result = isolation.scrub_environment(source, home=home, tmp=tmp, user="workspace")
        self.assertEqual(
            set(result),
            {"HOME", "LANG", "LC_ALL", "LOGNAME", "PATH", "TERM", "TMPDIR", "USER"},
        )
        self.assertEqual(result["HOME"], str(home))
        self.assertEqual(result["TMPDIR"], str(tmp))
        self.assertEqual(result["LANG"], "nl_NL.UTF-8")
        self.assertEqual(result["LC_ALL"], "nl_NL.UTF-8")
        self.assertEqual(result["TERM"], "xterm-256color")
        self.assertEqual(result["USER"], "workspace")
        self.assertEqual(result["PATH"], "/usr/bin:/bin")
        self.assertNotIn("secret", " ".join(result.values()))
        fallback = isolation.scrub_environment(
            {"LANG": "bad locale\n", "TERM": "xterm;rm"}, home=home, tmp=tmp, user="workspace",
        )
        self.assertEqual(fallback["LANG"], "C.UTF-8")
        self.assertEqual(fallback["TERM"], "dumb")
        with self.assertRaises(ValueError):
            isolation.scrub_environment({"TERM": "x"}, home=home, tmp=tmp, user="bad/user")
        with self.assertRaises(ValueError):
            isolation.scrub_environment(
                {}, home=home, tmp=tmp, user="workspace", path="/usr/bin:/nonexistent/../bin",
            )
        with self.assertRaises(ValueError):
            isolation.scrub_environment({}, home="relative", tmp=tmp, user="workspace")
        with self.assertRaises(TypeError):
            isolation.scrub_environment([], home=home, tmp=tmp, user="workspace")

    def test_identity_requires_distinct_uid_and_privilege(self):
        """Reject same-UID, bool, negative and unprivileged identity facts."""
        isolation.validate_identity(1, 1, euid=0)
        with self.assertRaises(PermissionError):
            isolation.validate_identity(0, 0, euid=0)
        with self.assertRaises(PermissionError):
            isolation.validate_identity(1, 1, euid=1000, is_root=False)
        isolation.validate_identity(1, 1, euid=1000, is_root=True)
        for uid, gid in ((-1, 1), (1, True), (2**32 - 1, 1)):
            with self.subTest(uid=uid, gid=gid), self.assertRaises(ValueError):
                isolation.validate_identity(uid, gid, euid=0)

    def test_limits_validation_and_prlimit_arguments(self):
        """Validate bounded limits and render exact soft/hard pairs."""
        limits = isolation.IsolationLimits(nofile=32, nproc=16, fsize=4096, core=0)
        self.assertEqual(
            isolation.rlimit_arguments(limits),
            [
                "--nofile=32:32",
                "--nproc=16:16",
                "--fsize=4096:4096",
                "--core=0:0",
            ],
        )
        for field in ("nofile", "nproc", "fsize", "core"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                isolation.IsolationLimits(**{field: -1})
            with self.subTest(field=field, bool=True), self.assertRaises(ValueError):
                isolation.IsolationLimits(**{field: True})
        with self.assertRaises(ValueError):
            isolation.IsolationLimits(nofile=0)
        with self.assertRaises(TypeError):
            isolation.rlimit_arguments("invalid")

    def test_bubblewrap_plan_composes_fail_closed_layers(self):
        """Apply prlimit, setpriv drop, no_new_privs then a namespaced view."""
        self.assertIn("bwrap", self.tools, "bubblewrap must be installed for this test")
        read_only = self.root / "state"
        read_only.mkdir(mode=0o711)
        plan = self.build(
            ["/bin/sh", "-c", "echo hello"],
            environment={"LD_PRELOAD": "/nonexistent/evil.so", "TERM": "xterm"},
            read_only_paths=(read_only,),
        )
        command = plan.command
        self.assertEqual(command[0], self.tools["prlimit"])
        setpriv_index = command.index(self.tools["setpriv"])
        bwrap_index = command.index(self.tools["bwrap"])
        self.assertLess(setpriv_index, bwrap_index)
        self.assertIn("--", command[:setpriv_index])
        self.assertIn("--reuid=1", command[setpriv_index:bwrap_index])
        self.assertIn("--regid=1", command[setpriv_index:bwrap_index])
        self.assertIn("--clear-groups", command[setpriv_index:bwrap_index])
        self.assertIn("--no-new-privs", command[setpriv_index:bwrap_index])
        self.assertIn("--pdeathsig=kill", command[setpriv_index:bwrap_index])
        bwrap = command[bwrap_index:]
        for required in (
            "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts",
            "--share-net", "--die-with-parent", "--new-session", "--clearenv",
            "--ro-bind", "/usr", "--bind", str(self.work), "/workspace",
            "--chdir", "/workspace", str(read_only),
        ):
            self.assertIn(required, bwrap)
        self.assertNotIn("--unshare-net", bwrap)
        state_index = bwrap.index(str(read_only))
        self.assertEqual(bwrap[state_index - 1], "--ro-bind")
        self.assertEqual(bwrap[state_index + 1], str(read_only))
        self.assertNotIn("/home", bwrap)
        self.assertNotIn("LD_PRELOAD", plan.environment)
        self.assertEqual(plan.environment["HOME"], "/workspace")
        self.assertEqual(plan.environment["TMPDIR"], "/workspace/.tmp")
        self.assertEqual(plan.mechanisms["identity_drop"], "setpriv:uid=1:gid=1")
        self.assertEqual(plan.mechanisms["no_new_privs"], "setpriv")
        self.assertEqual(plan.mechanisms["bwrap_namespaces"], ["user", "ipc", "pid", "uts"])
        self.assertEqual(plan.mechanisms["network"], "shared")
        self.assertEqual(plan.mechanisms["filesystem"], "bwrap-allowlist")
        self.assertIs(plan.mechanisms["enforcement_verified"], False)
        self.assertEqual(command[-3:], ("/bin/sh", "-c", "echo hello"))

    def test_bwrap_isolated_network_and_setpriv_rejection(self):
        """Request net isolation only when bubblewrap is the selected sandbox."""
        if "bwrap" not in self.tools:
            self.skipTest("bubblewrap is unavailable")
        plan = self.build(["/bin/true"], network="isolated")
        self.assertIn("--unshare-net", plan.command)
        self.assertEqual(plan.mechanisms["network"], "isolated")
        self.assertIn("net", plan.mechanisms["bwrap_namespaces"])
        if "setpriv" in self.tools and "prlimit" in self.tools:
            with self.assertRaises(RuntimeError):
                self.build(["/bin/true"], sandbox="setpriv", network="isolated")

    def test_setpriv_plan_and_landlock_allowlist(self):
        """Bind host paths only in the no-namespace mode and declare Landlock."""
        self.assertIn("setpriv", self.tools)
        self.assertIn("prlimit", self.tools)
        read_only = self.root / "state"
        read_only.mkdir(mode=0o711)
        plan = self.build(["/bin/true"], sandbox="setpriv", landlock=True,
                          read_only_paths=(read_only,))
        command = plan.command
        self.assertNotIn(self.tools["bwrap"], command)
        self.assertIn("--landlock-access", command)
        self.assertIn("fs", command)
        rules = [
            command[index + 1]
            for index, argument in enumerate(command[:-1])
            if argument == "--landlock-rule"
        ]
        self.assertTrue(any(rule.endswith(f":{self.work}") for rule in rules))
        self.assertTrue(any(rule.endswith(f":{read_only}") for rule in rules))
        self.assertTrue(any(rule.endswith(":/usr") for rule in rules))
        self.assertEqual(plan.environment["HOME"], str(self.work))
        self.assertEqual(plan.mechanisms["landlock"], "setpriv-fs-allowlist")
        self.assertEqual(plan.mechanisms["network"], "shared(not isolated)")
        self.assertEqual(plan.mechanisms["filesystem"], "host(shared)")
        with self.assertRaises(RuntimeError):
            self.build(["/bin/true"], sandbox="bwrap", landlock=True)

    def test_unsafe_or_missing_directories_fail_closed(self):
        """Never map a symlinked or non-existing workspace into a sandbox."""
        link = self.root / "link"
        link.symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.build(["/bin/true"], read_only_paths=(link,))
        with self.assertRaises(ValueError):
            self.build(["/bin/true"], read_only_paths=(self.root / "missing",))
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        self.build(["/bin/true"], environment={})
        with (
            mock.patch("workspace_isolation.os.geteuid", return_value=0),
            self.assertRaises(ValueError),
        ):
            isolation.build_launch_plan(
                ["/bin/true"], client_uid=1, client_gid=1, work_dir=self.work,
                home=outside, tmp_dir=self.tmp, tool_paths=self.tools,
            )

    def test_bubblewrap_actually_hides_host_home_and_scrubs_env(self):
        """Execute the built bwrap prefix without claiming the skipped UID drop."""
        if "bwrap" not in self.tools:
            self.skipTest("bubblewrap is unavailable")
        (self.work / "hello").write_text("inside\n")
        read_only = self.root / "state"
        read_only.mkdir(mode=0o711)
        (read_only / "token").write_text("bound\n")
        plan = self.build(
            ["/bin/sh", "-c", (
                'printf "%s|%s|%s\\n" "$HOME" "$TMPDIR" "${LD_PRELOAD-unset}"; '
                f'cat /workspace/hello; test ! -e /home && echo no-home; cat {read_only}/token'
            )],
            environment={"LD_PRELOAD": "/nonexistent/evil.so", "LANG": "C.UTF-8"},
            read_only_paths=(read_only,),
        )
        bwrap = plan.command[plan.command.index(self.tools["bwrap"]):]
        result = subprocess.run(
            bwrap, env=plan.environment, capture_output=True, text=True, timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "/workspace|/workspace/.tmp|unset\ninside\nno-home\nbound\n")

    def test_landlock_actually_allows_workspace_and_denies_sibling(self):
        """Observe kernel Landlock denial rather than trusting option spelling."""
        if not {"setpriv", "prlimit"}.issubset(self.tools):
            self.skipTest("setpriv/prlimit are unavailable")
        if not isolation.detect_tools(self.tools)["setpriv"].get("landlock_options"):
            self.skipTest("setpriv does not advertise Landlock options")
        allowed = self.work / "allowed"
        allowed.write_text("allowed")
        denied = self.root / "denied"
        denied.write_text("leaked")
        plan = self.build(
            [
                "/bin/sh", "-c",
                f"cat {allowed}; if cat {denied} 2>/dev/null; then echo LEAK; fi",
            ],
            sandbox="setpriv",
            landlock=True,
        )
        command = without_identity_drop(plan.command, self.tools["setpriv"])
        result = subprocess.run(
            command, env=plan.environment, capture_output=True, text=True, timeout=20,
            check=False,
        )
        if result.returncode != 0 and "landlock" in result.stderr.lower():
            self.skipTest(f"kernel does not support Landlock here: {result.stderr.strip()}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "allowed")

    def test_detect_tools_reports_availability_honestly(self):
        """Return path, version and Landlock option facts for each helper."""
        report = isolation.detect_tools(self.tools)
        self.assertEqual(set(report), {"setpriv", "prlimit", "bwrap"})
        for name in ("setpriv", "prlimit"):
            self.assertTrue(report[name]["available"])
            self.assertTrue(os.path.isabs(report[name]["path"]))
            self.assertIsInstance(report[name].get("version"), str)
        if report["setpriv"]["available"]:
            self.assertIsInstance(report["setpriv"]["landlock_options"], bool)
        missing = isolation.detect_tools({"setpriv": self.root / "missing"})
        self.assertFalse(missing["setpriv"]["available"])
        self.assertIn("detail", missing["setpriv"])

    def test_run_isolated_captures_input_and_enforces_timeout(self):
        """Exercise bounded no-shell execution and cleanup of a timed-out child."""
        environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
        script = "import sys; data=sys.stdin.buffer.read(); print(data.decode()); print('err', file=sys.stderr)"
        plan = isolation.IsolationPlan(
            (sys.executable, "-B", "-c", script),
            environment,
            {"test": True},
            self.work,
            self.tmp,
        )
        result = isolation.run_isolated(plan, input_bytes=b"payload", capture=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"payload")
        self.assertEqual(result.stderr.strip(), b"err")
        pid_path = self.root / "child.pid"
        sleeper = isolation.IsolationPlan(
            (
                sys.executable, "-B", "-c",
                "import os,time; open(" + repr(str(pid_path)) + ",'w').write(str(os.getpid())); "
                "time.sleep(30)",
            ),
            environment,
            {"test": True},
            self.work,
            self.tmp,
        )
        started = time.monotonic()
        with self.assertRaises(isolation.IsolationTimeout):
            isolation.run_isolated(sleeper, timeout=0.2)
        self.assertLess(time.monotonic() - started, 5)
        pid = int(pid_path.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)


if __name__ == "__main__":
    unittest.main()
