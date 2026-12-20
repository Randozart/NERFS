#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Submit a fixed synthetic record replacement to the Linux lab broker."""

import argparse
import json
import socket
from pathlib import Path

from workspace_broker import PACKET_LIMIT
from workspace_record import MAX_RECORD_BYTES, validate_request
from workspace_session_binding import read_token_fd, token_fd_from_environment


def exchange(conn, fields):
    """Send and receive one request without changing the peer connection."""
    conn.send(json.dumps(fields).encode("ascii"))
    return json.loads(conn.recv(PACKET_LIMIT))


def bind_connection(conn):
    """Present the inherited session capability when the launcher provided one."""
    descriptor = token_fd_from_environment()
    if descriptor is None:
        return
    try:
        token = read_token_fd(descriptor)
    except ValueError as error:
        raise ValueError("invalid session capability") from error
    result = exchange(conn, {"command": "bind", "token": token})
    if result.get("bound") is not True:
        raise ValueError("session capability rejected")


def commit(conn, number, operation):
    """Report transport failure as an unknown outcome after commit submission."""
    try:
        result = exchange(conn, {"command": "commit", "request": number})
        return result["generation"]
    except KeyError:
        if result.get("error") != "storage outcome unavailable":
            raise ValueError(f"Commit rejected: {result.get('error', 'invalid reply')}") from None
    except (OSError, ValueError):
        pass
    raise RuntimeError(f"Commit outcome unknown. Ask the operator for receipt {operation!r}.")


def replace_record(args):
    """Propose the exact payload and wait for confirmation before committing."""
    with args.source.open("rb") as source:
        contents = source.read(MAX_RECORD_BYTES + 1)
    validate_request(args.operation, args.expected, contents)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(10)
        conn.connect(str(args.directory / "client.sock"))
        bind_connection(conn)
        result = exchange(conn, {"command": "propose", "operation": args.operation,
                                 "expected": args.expected, "contents": contents.hex()})
        if "request" not in result:
            raise ValueError(f"Proposal rejected: {result.get('error', 'invalid reply')}")
        number = result["request"]
        print(f"Submitted request {number}.", flush=True)
        if input("Type commit after the operator approves: ").strip() != "commit":
            raise ValueError("Request cancelled.")
        return commit(conn, number, args.operation)


def main():
    """Submit one record and display its durable generation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("operation")
    parser.add_argument("expected", type=int)
    parser.add_argument("source", type=Path)
    try:
        generation = replace_record(parser.parse_args())
        print(f"Committed generation {generation}.")
    except (OSError, ValueError, RuntimeError, EOFError) as error:
        raise SystemExit(str(error) or "Request cancelled.") from error


if __name__ == "__main__":
    main()
