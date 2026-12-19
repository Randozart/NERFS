# SPDX-License-Identifier: GPL-2.0-only
"""Local Absinthe simulator. Input is data, never shell syntax."""

import argparse
import secrets
import time
from dataclasses import dataclass
from enum import Enum

from fairy import BEARINGS, CLUES, Journey, begin
from nerfs import DOORS, FILES, Room, listing


class Gate(Enum):
    """Only a successful probe can reach the simulated verifier."""

    NONSENSE = "nonsense"
    IDENTITY = "identity"
    VERIFY = "verify"


@dataclass
class Session:
    """Keep the paper compass across resets, discarding the entire journey."""

    room: Room = Room.MIRAGE
    gate: Gate | None = None
    deadline: float | None = None

    journey: Journey | None = None
    piece: str = "knight"
    forward: str = "north"
    turn: str = "right"

    def reset(self) -> str:
        """Drop all session state when returning to the facade."""
        self.room = Room.MIRAGE
        self.gate = self.deadline = self.journey = None
        return self.room.path

    def challenge(self, line: str) -> str:
        """Keep nonsense free, including while awaiting an identity result."""
        if line == "cancel":
            self.gate = None
            self.journey = None
            return "Cancelled."
        if line.startswith("mash ") and line[5:].strip():
            if self.gate == Gate.IDENTITY:
                self.gate = Gate.VERIFY
            if self.gate == Gate.VERIFY:
                return "Free probe. Use ok or fail to simulate identity verification."
        elif self.gate != Gate.VERIFY or line != "ok":
            return self.reset()
        self.gate = None
        if self.journey is None:
            return self.reset()
        self.journey.advance("take key")
        return "The key is warm."

    def play(self, line: str, now: float, choose) -> str:
        """Use identical narration for matching and diverted paths."""
        trail = self.journey
        if trail is None:
            return self.navigate(line)
        if line == "take key":
            self.gate = choose((Gate.NONSENSE, Gate.IDENTITY))
            return "Indulge the Absinthe. Try mash <nonsense> or cancel."
        if line == "pass door":
            self.room = Room.CELLAR if trail.destination_is_real() else Room.REFLECTION
            self.journey = None
            self.deadline = now + 60
            return self.room.path
        if line.startswith("go "):
            trail.advance(line)
            return "The trees politely rearrange themselves."
        replies = {
            "greet fairy": CLUES[trail.piece],
            "open door with key": "The lock sighs. The door swings open.",
        }
        if line in replies:
            trail.advance(line)
            return replies[line]
        return self.navigate(line)

    def step(self, line: str, now: float, choose=secrets.choice) -> str:
        """Check the lease after waiting for input and before resolving any name."""
        if self.deadline is not None and now >= self.deadline:
            self.reset()
        if self.gate:
            return self.challenge(line)
        if line == "wsl" and self.room == Room.MIRAGE:
            self.room = Room.WSL
            return self.room.path
        if line == "absh":
            if self.room == Room.GLADE and not self.journey:
                self.journey = begin(self.piece, self.forward, self.turn)
            return ""
        if line == "leave":
            return self.reset()
        return self.play(line, now, choose)

    def navigate(self, line: str) -> str:
        """Resolve literal room commands without consulting host paths."""
        if line.startswith("cd ") and line[3:] in DOORS[self.room]:
            self.journey = None
            self.room = DOORS[self.room][line[3:]]
            return self.room.path
        if self.journey and line == "cat .fairy":
            return "A tiny voice demands a proper greeting. Try greet fairy."
        if self.journey and line == "ls -a":
            return ".fairy  " + listing(self.room, True)
        if line.startswith("cat "):
            return FILES[self.room].get(line[4:], "No such file.")
        if line in ("ls", "ls -a"):
            return listing(self.room, line == "ls -a")
        if line != "pwd":
            return "Command unavailable."
        return self.room.path


def main() -> None:
    """Run a line-based lab without shell expansion, history or secret prompts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--piece", choices=CLUES, default="knight")
    parser.add_argument("--forward", choices=BEARINGS, default="north")
    parser.add_argument("--turn", choices=("left", "right"), default="right")
    args = parser.parse_args()
    session = Session(piece=args.piece, forward=args.forward, turn=args.turn)
    print("NERFS lab | Never enter passwords. All identity checks are simulated.")
    print("wsl, ls [-a], cat NAME, cd DOOR, pwd, absh, leave, exit")
    while True:
        try:
            line = input("absinthe> " if session.gate else "lab> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if line == "exit":
            break
        print(session.step(line, time.monotonic()))


if __name__ == "__main__":
    main()
