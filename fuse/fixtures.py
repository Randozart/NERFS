# SPDX-License-Identifier: GPL-2.0-only
"""Capture only the deterministic public room fixtures at build time."""

import json
import subprocess
import sys
from pathlib import Path


def fixtures(binary, route, stages):
    """Check selected graph, inner room and both file replies."""
    events = (*route, "cat ledger", "still", "cat recipe")
    lines = subprocess.check_output(
        [binary, *events], text=True, timeout=5
    ).splitlines()
    if len(lines) != len(events) or lines[:-3] != stages or lines[-2] != {"11": "16", "13": "17"}[stages[-1]]:
        raise ValueError(f"unexpected room trace for {stages[-1]}")
    values = (lines[-3], lines[-1])
    if any(not value or value == "No such file." for value in values):
        raise ValueError("missing room fixture")
    return values


def main():
    """Generate distinct C objects for both checked graphs."""
    start = ("wsl", "glade", "absh")
    cellar = (*start, "greet", "take", "mash", "north", "north", "east", "open", "pass")
    mirror = fixtures(sys.argv[1], (*start, "pass"), ["1", "2", "3", "13"])
    inner = fixtures(sys.argv[1], cellar, [str(stage) for stage in range(1, 12)])
    names = ("ledger", "recipe", "cellar_ledger", "cellar_recipe")
    header = "".join(
        f"static const char {name}[] = {json.dumps(value + chr(10))};\n"
        for name, value in zip(names, (*mirror, *inner), strict=True)
    )
    Path(sys.argv[2]).write_text(header, encoding="ascii")


if __name__ == "__main__":
    main()
