# SPDX-License-Identifier: GPL-2.0-only
"""A tiny synthetic namespace. Every path is a literal room or door."""

from enum import Enum


class Room(Enum):
    """The room determines both the visible files and the available exits."""

    MIRAGE = "C:\\Users\\admin"
    WSL = "/home/admin"
    GLADE = "/home/admin/glade"
    REFLECTION = "mirror:/cellar"
    REFLECTED_STILL = "mirror:/cellar/still"
    CELLAR = "/cellar"
    STILL = "/cellar/still"

    @property
    def path(self) -> str:
        """Present the same working directory on both sides of the glass."""
        return self.value.removeprefix("mirror:")


FILES = {
    Room.MIRAGE: {"welcome.txt": "Windows facade. Try wsl."},
    Room.WSL: {"notes": "Drink in the glade."},
    Room.GLADE: {},
    Room.REFLECTION: {"ledger": "Batch 42. Wormwood accounted for."},
    Room.REFLECTED_STILL: {
        "recipe": "Anise, fennel, and an improbable amount of geometry."
    },
    Room.CELLAR: {"ledger": "Batch 42. Wormwood accounted for."},
    Room.STILL: {"recipe": "Anise, fennel, and an improbable amount of geometry."},
}

# The same door leads back to the cellar if you keep walking forward.
DOORS = {
    Room.MIRAGE: {},
    Room.WSL: {"/mnt/c": Room.MIRAGE, "glade": Room.GLADE},
    Room.GLADE: {"..": Room.WSL},
    Room.REFLECTION: {"still": Room.REFLECTED_STILL},
    Room.REFLECTED_STILL: {"still": Room.REFLECTION, "..": Room.REFLECTION},
    Room.CELLAR: {"still": Room.STILL},
    Room.STILL: {"still": Room.CELLAR, "..": Room.CELLAR},
}


def listing(room: Room, hidden: bool) -> str:
    """List only the current pocket, hiding dotfiles unless requested."""
    names = [name for name in FILES[room] if hidden or not name.startswith(".")]
    return "  ".join(names + list(DOORS[room]))
