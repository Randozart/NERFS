# SPDX-License-Identifier: GPL-2.0-only
"""Capture only the deterministic public mirror fixtures at build time."""

import json
import subprocess
import sys
from pathlib import Path


def main():
    """Reject drift in the mirror walk before producing the C literals."""
    events = ("wsl", "glade", "absh", "pass", "cat ledger", "still", "cat recipe")
    lines = subprocess.check_output(
        [sys.argv[1], *events], text=True, timeout=5
    ).splitlines()
    if len(lines) != 7 or lines[:4] != ["1", "2", "3", "13"] or lines[5] != "17":
        raise ValueError("unexpected mirror trace")
    entries = {"ledger": lines[4], "recipe": lines[6]}
    if any(not value or value == "No such file." for value in entries.values()):
        raise ValueError("missing mirror fixture")
    header = "".join(
        f"static const char {name}[] = {json.dumps(value + chr(10))};\n"
        for name, value in entries.items()
    )
    Path(sys.argv[2]).write_text(header, encoding="ascii")


if __name__ == "__main__":
    main()
