# SPDX-License-Identifier: GPL-2.0-only
"""Paper compass and bounded parser state for the Green Fairy."""

from dataclasses import dataclass

CLUES = {
    "knight": "You horse-faced oaf. Even your shadow walks with a limp.",
    "rook": "You built a tower of excuses and forgot the stairs.",
    "bishop": "A crooked bishop! Can't even sin in a straight line.",
    "pawn": "Crawl along, little pawn. One step is quite enough for you.",
}
BEARINGS = ("north", "east", "south", "west")


def route(piece: str, forward: str, turn: str) -> tuple[str, ...]:
    """Translate a piece into footsteps relative to the operator's paper compass."""
    offset = 1 if turn == "right" else -1
    side = BEARINGS[(BEARINGS.index(forward) + offset) % 4]
    return {
        "knight": (forward, forward, side),
        "rook": (forward, forward, forward),
        "bishop": (forward, side, forward, side),
        "pawn": (forward,),
    }[piece]


@dataclass
class Journey:
    """Track only the next expected action and a sticky diversion."""

    piece: str
    steps: tuple[str, ...]
    position: int = 0
    diverted: bool = False

    def advance(self, action: str) -> None:
        """A mistake cannot be undone by appending a correct suffix."""
        if self.position < len(self.steps) and self.steps[self.position] == action:
            self.position += 1
        else:
            self.diverted = True

    def destination_is_real(self) -> bool:
        """Require the entire ordered ritual, including the verified key."""
        return not self.diverted and self.position == len(self.steps)


def begin(piece: str, forward: str, turn: str) -> Journey:
    """Compile the selected clue into the exact sequence before passage."""
    moves = tuple("go " + direction for direction in route(piece, forward, turn))
    return Journey(piece, ("greet fairy", "take key", *moves, "open door with key"))
