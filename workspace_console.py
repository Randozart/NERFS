#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Operate on a local synthetic workspace record from a Linux terminal."""

import argparse
import time
from pathlib import Path

import workspace_policy as policy
from workspace_record import (
    MAX_RECORD_BYTES,
    committed_generation,
    initialize,
    replace,
    validate_request,
)


def approve(reader, terminal, database, args, length):
    """Show the exact synthetic target before requesting an explicit decision."""
    terminal.write(
        f"Replace synthetic record in {str(database)!r}\n"
        f"Operation {args.operation!r}, expected generation {args.expected}, {length} bytes.\n"
        "Type replace to approve for 60 seconds: "
    )
    terminal.flush()
    if reader.readline(128).strip() != "replace":
        raise PermissionError("record replacement declined")
    return policy.lease_after(time.clock_gettime_ns(time.CLOCK_BOOTTIME))


def replace_record(database, args):
    """Read bounded input and check the same local lease at both admission points."""
    with args.source.open("rb") as source:
        contents = source.read(MAX_RECORD_BYTES + 1)
    validate_request(args.operation, args.expected, contents)
    tty = Path("/dev/tty")
    with tty.open("r", encoding="utf-8") as reader, tty.open("w", encoding="utf-8") as terminal:
        deadline = approve(reader, terminal, database, args, len(contents))
        return replace(
            database, args.operation, args.expected, contents,
            lambda: policy.live(time.clock_gettime_ns(time.CLOCK_BOOTTIME), deadline) == 1,
        )


def arguments():
    """Define separate initialization, replacement and receipt commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    receipt = commands.add_parser("receipt")
    receipt.add_argument("operation")
    write = commands.add_parser("replace")
    write.add_argument("operation")
    write.add_argument("expected", type=int)
    write.add_argument("source", type=Path)
    return parser.parse_args()


def main():
    """Report durable outcomes and leave previous records intact on denial."""
    args = arguments()
    database = args.database.resolve()
    try:
        if args.command == "init":
            initialize(database)
        elif args.command == "receipt":
            generation = committed_generation(database, args.operation)
            print("No committed receipt." if generation is None else f"Committed generation {generation}.")
        else:
            print(f"Committed generation {replace_record(database, args)}.")
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
