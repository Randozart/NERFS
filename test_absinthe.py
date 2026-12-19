# SPDX-License-Identifier: GPL-2.0-only
"""Contract examples using a controlled clock and deterministic gates."""

import unittest

from absinthe import Gate, Room, Session


class SessionCase(unittest.TestCase):
    """Drive transitions through the same command interface as the demo."""

    def setUp(self):
        """Begin each scenario outside WSL."""
        self.s = Session()

    def open_gate(self, gate):
        """Enter WSL and select a particular challenge for this scenario."""
        self.s.step("wsl", 0)
        for line in ("cd glade", "absh", "greet fairy"):
            self.s.step(line, 0)
        self.s.step("take key", 0, lambda options: gate)
        self.assertEqual(self.s.gate, gate)

    def walk(self, path, now=1):
        """Collect visible narration without consulting the destination."""
        lines = ["go " + move for move in path.split()]
        lines.extend(["open door with key", "pass door"])
        return [self.s.step(line, now) for line in lines]


class RitualTests(SessionCase):
    """Check the WSL boundary, free probes and lease."""

    def test_only_wsl(self):
        """No facade command except wsl can begin a crossing."""
        for cmd in ("indulge", "cd /cellar", "ok", "mash abc", "bash", "sudo"):
            self.s.step(cmd, 0)
            self.assertEqual(self.s, Session())
        self.s.step("wsl", 0)
        self.assertNotIn(".fairy", self.s.step("ls", 0))
        self.s.step("absh", 0)
        self.s.step("indulge", 0)
        self.assertEqual(self.s, Session(Room.WSL))
        self.assertNotIn(".fairy", self.s.step("ls -a", 0))
        self.assertEqual(self.s.step("cat ledger", 0), "No such file.")
        self.s.step("cd /mnt/c", 0)
        self.assertEqual(self.s, Session())

    def test_free_retries(self):
        """Repeated nonsense costs nothing and cannot satisfy identity."""
        self.open_gate(Gate.IDENTITY)
        for _ in range(3):
            self.s.step("mash fj;kd", 0)
            self.assertEqual(self.s.gate, Gate.VERIFY)
            self.assertEqual(self.s.room, Room.GLADE)
        self.s.step("ok", 4)
        self.assertEqual(self.s.room, Room.GLADE)
        self.assertIsNone(self.s.deadline)
        self.walk("north north east", 4)
        self.assertEqual(self.s, Session(Room.CELLAR, deadline=64))

    def test_early_answer(self):
        """An identity result cannot replace a probe on either gate."""
        for gate in (Gate.IDENTITY, Gate.NONSENSE):
            self.open_gate(gate)
            self.s.step("ok", 0)
            self.assertEqual(self.s, Session())

    def test_failure_and_cancel(self):
        """Denial returns to the facade while cancellation stays in WSL."""
        self.open_gate(Gate.IDENTITY)
        self.s.step("mash abc", 0)
        self.s.step("fail", 0)
        self.assertEqual(self.s, Session())
        self.open_gate(Gate.NONSENSE)
        self.s.step("cancel", 0)
        self.assertEqual(self.s, Session(Room.GLADE))

    def test_geometry_and_expiry(self):
        """Check exact expiry before a read in the second pocket."""
        self.open_gate(Gate.NONSENSE)
        self.s.step("mash asdf;", 2)
        self.walk("north north east", 2)
        self.assertIn("Wormwood", self.s.step("cat ledger", 3))
        self.assertEqual(self.s.step("cd still", 4), "/cellar/still")
        self.assertEqual(self.s.step("cd still", 5), "/cellar")
        self.s.step("cd still", 6)
        self.assertIn("Anise", self.s.step("cat recipe", 61.99))
        self.assertEqual(self.s.step("cat recipe", 62), "No such file.")
        self.assertEqual(self.s, Session())

    def test_literal_names(self):
        """Host paths, traversal and shell separators have no effect."""
        for name in ("/etc/passwd", "../ledger", "welcome.txt; wsl"):
            self.assertEqual(self.s.step("cat " + name, 0), "No such file.")
        self.assertEqual(self.s, Session())


class FairyTests(SessionCase):
    """Check the parser and the mirror namespace."""

    def test_clearing(self):
        """Leaving the clearing removes both clue and progress."""
        for cmd in ("wsl", "cd glade"):
            self.s.step(cmd, 0)
        self.assertEqual(self.s.step("cat .fairy", 0), "No such file.")
        self.s.step("absh", 0)
        self.assertNotIn(".fairy", self.s.step("ls", 0))
        self.assertIn(".fairy", self.s.step("ls -a", 0))
        self.assertIn("horse-faced", self.s.step("greet fairy", 0))
        self.s.step("cd ..", 0)
        self.s.step("cd glade", 0)
        self.assertEqual(self.s, Session(Room.GLADE))

    def test_eight_doors(self):
        """Only one bearing reaches the cellar with identical visible replies."""
        paths = (
            "north north east",
            "north north west",
            "south south east",
            "south south west",
            "east east north",
            "east east south",
            "west west north",
            "west west south",
        )
        self.check_compass(paths, "north", "right", 0)
        self.check_compass(paths, "west", "left", 7)

    def check_compass(self, paths, forward, turn, winner):
        """Compare complete journeys with the matching orientation as control."""
        transcripts = []
        for index, path in enumerate(paths):
            self.s = Session(forward=forward, turn=turn)
            self.open_gate(Gate.NONSENSE)
            self.s.step("mash abc", 0)
            replies = self.walk(path)
            destination = Room.CELLAR if index == winner else Room.REFLECTION
            self.assertEqual(self.s.room, destination)
            replies.extend(self.inspect_rooms())
            self.assertEqual(self.s.room, destination)
            transcripts.append(tuple(replies))
            self.s.step("pwd", 61)
            self.assertEqual(self.s.room, Room.MIRAGE)
        self.assertEqual(len(set(transcripts)), 1)

    def inspect_rooms(self):
        """Read both fixtures and try both ways back."""
        commands = (
            "pwd",
            "ls -a",
            "cat ledger",
            "cd still",
            "cat recipe",
            "cd ..",
            "cd still",
            "cd still",
        )
        return [self.s.step(cmd, 2) for cmd in commands]

    def test_bad_order(self):
        """Skipping the key or correcting a wrong turn keeps the reflection."""
        self.check_diversion(())
        self.check_diversion(("take key", "mash abc", "go west", "absh"))

    def check_diversion(self, prefix):
        """Finish a broken ritual and check the visible and internal outcomes."""
        self.s = Session()
        for cmd in ("wsl", "cd glade", "absh", "greet fairy", *prefix):
            self.s.step(cmd, 0, lambda options: Gate.NONSENSE)
        self.assertEqual(self.walk("north north east")[-1], "/cellar")
        self.assertEqual(self.s.room, Room.REFLECTION)

    def test_other_pieces(self):
        """Exercise each non-knight route independently of the route builder."""
        for piece, path in (
            ("rook", "north north north"),
            ("bishop", "north east north east"),
            ("pawn", "north"),
        ):
            self.s = Session(piece=piece)
            self.open_gate(Gate.NONSENSE)
            self.s.step("mash abc", 0)
            self.walk(path)
            self.assertEqual(self.s.room, Room.CELLAR)
