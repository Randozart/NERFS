# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the compiled Briev trace and compare destinations with Absinthe."""

import os
import re
import subprocess
import unittest
from itertools import product
from pathlib import Path

from absinthe import Gate, Room, Session
from fairy import BEARINGS, CLUES, route

START = ("wsl", "glade", "absh", "greet", "take", "mash")
IDENTITY = (*START[:4], "take-id")
WALK = ("north", "north", "east", "open", "pass")


def setUpModule():
    """Require a build from this checkout before invoking the trace."""
    build = subprocess.run(
        ["make", "check-mirror"], capture_output=True, text=True, timeout=180, check=False
    )
    report = build.stdout + build.stderr
    proven = re.search(r"--verify-bodies: \d+ proven \((\d+) own\)", report)
    if (
        build.returncode
        or proven is None
        or int(proven.group(1)) < 7
        or re.search(
            r": (step|tick_stage|remaining|navigate|fixture|expected_move|relative):",
            report,
        )
    ):
        raise AssertionError(report)


class CompiledTrace(unittest.TestCase):
    """Run isolated traces against the verified module build."""

    binary = (
        Path(os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")) / "session"
    )

    def replies(self, *actions):
        """Run one isolated session and require one output line per event."""
        output = subprocess.check_output([self.binary, *actions], text=True, timeout=5)
        lines = output.splitlines()
        self.assertEqual(len(lines), len(actions))
        return lines

    def trace(self, *actions):
        """Decode a position-only trace, rejecting stray text."""
        return [int(line) for line in self.replies(*actions)]


class SessionTrace(CompiledTrace):
    """Check progression and expiry under both challenges."""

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

    def test_lease_deadline(self):
        """Compare every simulated second with Python, including an attempted refresh."""
        for gate, side in product((Gate.NONSENSE, Gate.IDENTITY), ("east", "west")):
            with self.subTest(gate=gate, side=side):
                self.compare_lease(gate, side)

    def compare_lease(self, gate, side):
        """Start after a long prompt delay and reissue pass one second before expiry."""
        moves = ("north", "north", side)
        prefix = START[:-1] if gate == Gate.NONSENSE else IDENTITY
        answers = ("mash",) if gate == Gate.NONSENSE else ("mash", "ok")
        events = (*prefix, *("tick",) * 75, *answers, *moves, "open", "pass")
        session = reference(moves, gate, now=75)
        rooms = {Room.CELLAR: 11, Room.REFLECTION: 13, Room.MIRAGE: 0, Room.WSL: 1}
        expected = [rooms[session.room]]
        tail = []
        for elapsed in range(1, 62):
            tail.append("tick")
            session.step("pwd", 75 + elapsed)
            expected.append(rooms[session.room])
            if elapsed == 59:
                tail.append("pass")
                session.step("pass door", 134)
                expected.append(rooms[session.room])
        session.step("wsl", 136)
        expected.append(rooms[session.room])
        self.assertEqual(self.trace(*events, *tail, "wsl")[len(events) - 1 :], expected)

    def test_revoke(self):
        """Revocation clears active rooms, unfinished challenges and diversion."""
        for prefix in (
            START,
            IDENTITY,
            (*IDENTITY, "mash"),
            (*START, "west"),
            (*START, *WALK),
            (*START, "pass"),
        ):
            with self.subTest(prefix=prefix):
                self.assertEqual(
                    self.trace(*prefix, "revoke", "revoke", "pass", "ok", "wsl")[-5:],
                    [0, 0, 0, 0, 1],
                )

    def test_new_passage(self):
        """Re-entry must get exactly 60 fresh seconds after closure."""
        for close in ("leave", "revoke", "tick"):
            visit = (*START, *WALK, *("tick",) * 59)
            stages = self.trace(*visit, close, *visit, "tick")
            self.assertEqual(stages[len(visit)], 0)
            self.assertEqual(stages[-2:], [11, 0])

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
            {11: Room.CELLAR, 13: Room.REFLECTION}[stage], reference(moves, gate).room
        )


class CompassTrace(CompiledTrace):
    """Compare every fixed profile against the independent Python journey."""

    def profile(self, settings, *events):
        """Pass settings once and preserve one trace line per event."""
        output = subprocess.check_output(
            [self.binary, "--profile", *settings, *events], text=True, timeout=5
        )
        return output.splitlines()

    def test_all_profiles(self):
        """Exercise both challenges and a wrong, short and long walk per profile."""
        for piece, facing, turn in product(CLUES, BEARINGS, ("left", "right")):
            settings = (piece, facing, turn)
            with self.subTest(settings=settings):
                moves = route(*settings)
                wrong = (*moves[:-1], BEARINGS[(BEARINGS.index(moves[-1]) + 1) % 4])
                self.compare_routes(
                    settings, (moves, wrong, moves[:-1], (*moves, facing))
                )

    def compare_routes(self, settings, paths):
        """Reuse the configured session across resets, checking every passage."""
        events = []
        expected = []
        for gate, moves in product((Gate.NONSENSE, Gate.IDENTITY), paths):
            prefix = START if gate == Gate.NONSENSE else (*IDENTITY, "mash", "ok")
            events.extend((*prefix, *moves, "open", "pass", "leave"))
            oracle = reference(moves, gate, settings=settings)
            expected.append(
                (
                    len(events) - 2,
                    {Room.CELLAR: "11", Room.REFLECTION: "13"}[oracle.room],
                )
            )
        lines = self.profile(settings, *events)
        self.assertEqual(len(lines), len(events))
        for index, destination in expected:
            self.assertEqual(lines[index : index + 2], [destination, "0"])

    def test_bad_profile(self):
        """Never silently substitute the default for an invalid explicit profile."""
        for settings in (
            (),
            ("king", "north", "left"),
            ("pawn", "up", "right"),
            ("rook", "west", "up"),
        ):
            self.assertEqual(
                self.profile(settings, *START, *WALK), ["Invalid profile."]
            )

    def test_bishop_extra_stage(self):
        """Inspection and waiting preserve the fourth bishop move requirement."""
        events = (
            *START,
            "west",
            "tick",
            "ls -a",
            "south",
            "west",
            "south",
            "open",
            "pass",
        )
        self.assertEqual(
            self.profile(("bishop", "west", "left"), *events)[6:],
            ["18", "18", ".fairy  ..", "7", "8", "9", "10", "11"],
        )


class RoomTrace(CompiledTrace):
    """Compare every leased door and boundary with the Python graph."""

    def test_doors(self):
        """Cover both directions, absent edges and a full loop on either side."""
        for gate, side in product((Gate.NONSENSE, Gate.IDENTITY), ("east", "west")):
            with self.subTest(gate=gate, side=side):
                self.compare_walk(gate, side)

    def compare_walk(self, gate, side):
        """Require the reference room identity after every individual command."""
        moves = ("north", "north", side)
        prefix = START if gate == Gate.NONSENSE else (*IDENTITY, "mash", "ok")
        session = reference(moves, gate)
        rooms = {
            Room.CELLAR: 11,
            Room.REFLECTION: 13,
            Room.STILL: 16,
            Room.REFLECTED_STILL: 17,
        }
        doors = ("..", "still", "/mnt/c", "still", "still", "..", "..", "still")
        expected = [rooms[session.room]]
        for door in doors:
            session.step("cd " + door, 0)
            expected.append(rooms[session.room])
        result = self.trace(*prefix, *moves, "open", "pass", *doors)
        self.assertEqual(result[-len(expected) :], expected)

    def test_closure_in_still(self):
        """Walking at second 59 must not renew access or carry a room across visits."""
        for side, close in product(("east", "west"), ("tick", "leave", "revoke")):
            with self.subTest(side=side, close=close):
                visit = (*START, "north", "north", side, "open", "pass")
                inner = 16 if side == "east" else 17
                other = (*START, "pass") if side == "east" else (*START, *WALK)
                states = self.trace(
                    *visit, *("tick",) * 59, "still", close, "still", *other
                )
                self.assertEqual(states[-len(other) - 3 : -len(other)], [inner, 0, 0])
                self.assertEqual(states[-1], 13 if side == "east" else 11)

    def test_unleased_navigation(self):
        """Changing directory clears a journey, but cannot bypass a challenge."""
        self.assertEqual(
            self.trace("wsl", "glade", "absh", "greet", "..", "/mnt/c"),
            [1, 2, 3, 4, 1, 0],
        )
        self.assertEqual(
            self.trace(*START, "west", "..", "glade", "pass")[-4:], [12, 1, 2, 2]
        )
        for prompt in (START[:-1], IDENTITY, (*IDENTITY, "mash")):
            self.assertEqual(self.trace(*prompt, "..")[-1], 0)
        self.assertEqual(self.trace(*START, "still", "/mnt/c", *WALK)[-1], 11)


class FixtureReads(CompiledTrace):
    """Compare read output directly with the unchanged Python simulator."""

    def test_public_views(self):
        """Reveal the fairy only in the active glade and preserve ritual progress."""
        session = Session()
        commands = (
            "ls",
            "cat welcome.txt",
            "wsl",
            "ls -a",
            "cat notes",
            "cd glade",
            "ls -a",
            "cat .fairy",
            "absh",
            "ls",
            "ls -a",
            "cat .fairy",
            "cat ledger",
            "cat ../notes",
        )
        aliases = {
            "wsl": ("wsl", "1"),
            "cd glade": ("glade", "2"),
            "absh": ("absh", "3"),
        }
        tokens = []
        expected = []
        for line in commands:
            reply = session.step(line, 0)
            token, result = aliases.get(line, (line, reply))
            tokens.append(token)
            expected.append(result)
        self.assertEqual(
            self.replies(*tokens, *START[3:], *WALK),
            [*expected, *map(str, range(4, 12))],
        )

    def test_lease_reads(self):
        """Check both gates and graphs, one second before and exactly at expiry."""
        for gate, side in product((Gate.NONSENSE, Gate.IDENTITY), ("east", "west")):
            with self.subTest(gate=gate, side=side):
                self.compare_reads(gate, side)

    def compare_reads(self, gate, side):
        """Repeated reads and a directory change must never refresh the deadline."""
        moves = ("north", "north", side)
        session = reference(moves, gate)
        prefix = START if gate == Gate.NONSENSE else (*IDENTITY, "mash", "ok")
        visit = (*prefix, *moves, "open", "pass")
        reads = ("ls", "ls -a", "cat ledger", "cat recipe", "cat .fairy", "cat missing")
        root = [session.step(line, 0) for line in reads]
        session.step("cd still", 59)
        inner = [session.step(line, 59) for line in reads]
        expired = [session.step(line, 60) for line in reads]
        replies = self.replies(
            *visit, *reads, *("tick",) * 59, "still", *reads, "tick", *reads
        )
        self.assertEqual(replies[len(visit) : len(visit) + len(reads)], root)
        self.assertEqual(replies[-(2 * len(reads) + 1) :], [*inner, "0", *expired])

    def test_revoke_and_switch(self):
        """A prior recipe must disappear before entry into a different graph."""
        commands = (
            *START,
            *WALK,
            "still",
            "cat recipe",
            "revoke",
            "cat recipe",
            *START,
            "pass",
            "cat recipe",
            "cat ledger",
            "leave",
            "cat ledger",
        )
        lines = self.replies(*commands)
        self.assertIn("Anise", lines[len(START) + len(WALK) + 1])
        self.assertEqual(
            lines[len(START) + len(WALK) + 2 :][:2], ["0", "No such file."]
        )
        self.assertEqual(
            lines[-5:],
            [
                "13",
                "No such file.",
                "Batch 42. Wormwood accounted for.",
                "0",
                "No such file.",
            ],
        )

    def test_prompt_precedence(self):
        """Reading during a pending prompt consumes an invalid answer."""
        for prefix, command in product(
            (START[:-1], IDENTITY, (*IDENTITY, "mash")), ("ls", "ls -a", "cat .fairy")
        ):
            self.assertEqual(
                self.replies(*prefix, command, "cat ledger")[-2:],
                ["0", "No such file."],
            )

    def test_literal_names(self):
        """Reject alternate spellings and host paths without changing the room."""
        invalid = (
            "cat /etc/passwd",
            "cat ../ledger",
            "cat ./ledger",
            "cat ledger; leave",
            "cat ledger/",
            "cat LEDGER",
            "cat  ledger",
            "cat ledger ",
            "cat 🐎",
        )
        self.assertEqual(
            self.replies(*START, *WALK, *invalid, "ls")[-len(invalid) - 1 :],
            ["No such file."] * len(invalid) + ["ledger  still"],
        )


def reference(moves, gate, now=0, settings=("knight", "north", "right")):
    """Replay the same direction choices using the actual lab commands."""
    session = Session(piece=settings[0], forward=settings[1], turn=settings[2])
    commands = ["wsl", "cd glade", "absh", "greet fairy", "take key", "mash abc"]
    if gate == Gate.IDENTITY:
        commands.append("ok")
    commands.extend("go " + move for move in moves)
    for index, line in enumerate([*commands, "open door with key", "pass door"]):
        session.step(line, 0 if index < 5 else now, lambda options: gate)
    return session
