"""Exercise the compiled Briev trace and compare destinations with Absinthe."""

import os
import re
import subprocess
import unittest
from pathlib import Path

from absinthe import Gate, Room, Session

START = ("wsl", "glade", "absh", "greet", "take", "mash")
IDENTITY = (*START[:4], "take-id")
WALK = ("north", "north", "east", "open", "pass")


class SessionTrace(unittest.TestCase):
    """Check normalized events for the default knight and both synthetic gates."""

    @classmethod
    def setUpClass(cls):
        """Require a build from this checkout before invoking the trace."""
        build = subprocess.run(
            ["make", "briev"], capture_output=True, text=True, timeout=90, check=False
        )
        report = build.stdout + build.stderr
        if (
            build.returncode
            or not re.search(r"proven \([1-9][0-9]* own\)", report)
            or ": step:" in report
        ):
            raise AssertionError(report)
        cls.binary = (
            Path(os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")) / "session"
        )

    def trace(self, *actions):
        """Run one isolated session and require one stage per event."""
        output = subprocess.check_output([self.binary, *actions], text=True, timeout=5)
        stages = [int(line) for line in output.splitlines()]
        self.assertEqual(len(stages), len(actions))
        return stages

    def test_cellar(self):
        """Every valid event advances once and the destination holds until leave."""
        self.assertEqual(
            self.trace(*START, *WALK, "pass", "leave"), [*range(1, 12), 11, 0]
        )

    def test_entry(self):
        """Pre-entry commands cannot skip the WSL or glade requirements."""
        self.assertEqual(
            self.trace("pass", "glade", "absh", "wsl", "absh", "glade", "pass"),
            [0, 0, 0, 1, 1, 2, 2],
        )

    def test_early_passage(self):
        """The pending mash consumes pass as a bad answer, other early passes divert."""
        route = START + WALK
        for stage in range(3, 11):
            with self.subTest(stage=stage):
                expected = {5: 0, 10: 11}.get(stage, 13)
                self.assertEqual(
                    self.trace(*route[:stage], "pass")[-2:], [stage, expected]
                )

    def test_cancel_and_reset(self):
        """Cancel returns to the glade and leave resets every prefix."""
        self.assertEqual(self.trace(*START[:-1], "cancel", "absh")[-2:], [2, 3])
        route = START + WALK
        for stage in range(len(route) + 1):
            self.assertEqual(self.trace(*route[:stage], "leave")[-1], 0)

    def test_diversion(self):
        """Appending a correct suffix cannot undo a wrong move."""
        self.assertEqual(
            self.trace(*START, "west", *WALK, "pass", "leave")[6:],
            [12, 12, 12, 12, 12, 13, 13, 0],
        )

    def test_identity_challenge(self):
        """One or more probes are required before the simulated verdict."""
        for replies, expected in (
            (("ok",), [0]),
            (("fail",), [0]),
            (("cancel",), [2]),
            (("pass",), [0]),
            (("leave",), [0]),
            (("mash", "cancel"), [15, 2]),
            (("mash", "fail"), [15, 0]),
            (("mash", "leave"), [15, 0]),
            (("mash", "pass"), [15, 0]),
            (("mash", "mash", "ok"), [15, 15, 6]),
        ):
            with self.subTest(replies=replies):
                self.assertEqual(
                    self.trace(*IDENTITY, *replies)[3:], [4, 14, *expected]
                )

    def test_identity_reentry(self):
        """Cancellation clears the previous probe even when the gate is reopened."""
        events = (*IDENTITY, "mash", "cancel", "absh", "greet", "take-id", "ok")
        self.assertEqual(self.trace(*events)[4:], [14, 15, 2, 3, 4, 14, 0])

    def test_knight_destinations(self):
        """Compare all eight knight routes against the existing Python dispatcher."""
        for first, last in (
            ("north", "east"),
            ("north", "west"),
            ("south", "east"),
            ("south", "west"),
            ("east", "north"),
            ("east", "south"),
            ("west", "north"),
            ("west", "south"),
        ):
            with self.subTest(first=first, last=last):
                moves = (first, first, last)
                self.check_route(moves, START, Gate.NONSENSE)
                self.check_route(moves, (*IDENTITY, "mash", "ok"), Gate.IDENTITY)

    def check_route(self, moves, prefix, gate):
        """Compare a compiled passage with the chosen Python challenge."""
        stage = self.trace(*prefix, *moves, "open", "pass")[-1]
        self.assertEqual(
            {11: Room.CELLAR, 13: Room.REFLECTION}[stage], reference(moves, gate)
        )


def reference(moves, gate):
    """Replay the same direction choices using the actual lab commands."""
    session = Session()
    commands = ["wsl", "cd glade", "absh", "greet fairy", "take key", "mash abc"]
    if gate == Gate.IDENTITY:
        commands.append("ok")
    commands.extend("go " + move for move in moves)
    for line in [*commands, "open door with key", "pass door"]:
        session.step(line, 0, lambda options: gate)
    return session.room
