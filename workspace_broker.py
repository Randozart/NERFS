#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Broker one synthetic record operation between distinct Linux accounts."""

import argparse
import json
import os
import select
import selectors
import socket
import sqlite3
import stat
import struct
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from workspace_record import (
    GenerationConflict,
    committed_generation,
    initialize,
    replace,
    snapshot,
    validate_request,
)

PACKET_LIMIT = 16384
PENDING_NS = 60_000_000_000
LEASE_NS = 60_000_000_000
DISCONNECTED = select.POLLRDHUP | select.POLLHUP | select.POLLERR


def now_ns():
    """Use a clock that includes system suspend."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def peer_uid(conn):
    """Read the identity the Linux kernel bound to this connection."""
    credentials = struct.Struct("iII")
    return credentials.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                             credentials.size))[1]


def reply(conn, **fields):
    """Send one bounded response packet, dropping peers that cannot receive it."""
    conn.send(json.dumps(fields).encode("ascii"))


def connected(conn):
    """Check for peer closure before processing a queued EOF."""
    poller = select.poll()
    poller.register(conn, DISCONNECTED)
    return not poller.poll(0)


@dataclass
class Proposal:
    """Bind an exact request to the socket that submitted it."""

    number: int
    owner: socket.socket
    operation: str
    expected: int
    contents: bytes
    pending_until: int
    deadline: int = 0

    approver: socket.socket | None = None

    def live(self):
        """Check time and both connections at each storage admission point."""
        return (self.approver is not None and now_ns() < self.deadline
                and connected(self.owner) and connected(self.approver))


def matches(proposal, number):
    """Accept only the exact integer identifier displayed by the broker."""
    return type(number) is int and proposal.number == number


class Broker:
    """Serialize approval, withdrawal and one-shot commit on one dispatcher."""

    def __init__(self, database):
        """Start with no pending request or grant, regardless of past receipts."""
        self.database = database
        self.pending = None
        self.serial = 0

    def disconnect(self, conn):
        """Discard the connection's proposal when its endpoint closes."""
        if self.pending is not None and conn in (self.pending.owner, self.pending.approver):
            self.pending = None

    def discard_expired(self):
        """Clear expired and disconnected proposals before dispatch."""
        proposal = self.pending
        if proposal is not None and (now_ns() >= (proposal.deadline or proposal.pending_until)
                                     or not connected(proposal.owner)):
            self.pending = None

    def propose(self, conn, msg):
        """Hold exactly one fully validated write for operator inspection."""
        if self.pending is not None:
            raise ValueError("another request is pending")
        if not isinstance(msg["contents"], str):
            raise TypeError("expected hex contents")
        contents = bytes.fromhex(msg["contents"])
        validate_request(msg["operation"], msg["expected"], contents)
        self.serial += 1
        self.pending = Proposal(self.serial, conn, msg["operation"], msg["expected"], contents,
                                now_ns() + PENDING_NS)
        return {"request": self.serial}

    def owned(self, conn, msg):
        """Resolve a request only for the socket that submitted it."""
        proposal = self.pending
        if proposal is None or proposal.owner is not conn or not matches(proposal, msg["request"]):
            raise PermissionError("no matching request")
        return proposal

    def status(self, conn, msg):
        """Allow the submitting socket to wait for operator approval."""
        return {"approved": self.owned(conn, msg).live()}

    def read_snapshot(self):
        """Return the public synthetic record and its current generation."""
        generation, contents = snapshot(self.database)
        return {"generation": generation, "contents": contents.hex()}

    def commit(self, conn, msg):
        """Consume the exact approved request and return the durable generation."""
        proposal = self.owned(conn, msg)
        if not proposal.live():
            raise PermissionError("request is unapproved, expired or disconnected")
        self.pending = None
        generation = replace(self.database, proposal.operation, proposal.expected,
                             proposal.contents, proposal.live)
        return {"generation": generation}

    def operator(self, conn, msg):
        """Display, approve or withdraw an exact proposal, or recover a receipt."""
        command = msg["command"]
        if command == "receipt":
            return {"generation": committed_generation(self.database, msg["operation"])}
        if command == "inspect":
            return self.inspect()
        return self.decide(conn, command, msg["request"])

    def inspect(self):
        """Provide the full requested operation to the trusted endpoint."""
        proposal = self.pending
        if proposal is None:
            return {"request": None}
        return {"request": proposal.number, "operation": proposal.operation,
                "expected": proposal.expected, "contents": proposal.contents.hex(),
                "deadline_ns": proposal.deadline}

    def decide(self, conn, command, number):
        """Approve once or withdraw the matching request."""
        proposal = self.pending
        if proposal is None or not matches(proposal, number):
            raise PermissionError("no matching request")
        if command == "revoke":
            self.pending = None
            return {}
        if command == "approve" and not proposal.deadline:
            proposal.approver = conn
            proposal.deadline = now_ns() + LEASE_NS
            return {"deadline_ns": proposal.deadline}
        raise PermissionError("approval unavailable")


def dispatch(broker, conn, role, packet):
    """Apply only the commands available on the authenticated endpoint."""
    try:
        if len(packet) > PACKET_LIMIT:
            raise ValueError("request too large")
        msg = json.loads(packet)
        broker.discard_expired()
        if role == "operator":
            return broker.operator(conn, msg)
        return client_command(broker, conn, msg)
    except PermissionError:
        return {"error": "denied"}
    except GenerationConflict:
        return {"error": "conflict"}
    except (ValueError, KeyError, TypeError, RecursionError):
        return {"error": "invalid"}
    except sqlite3.Error:
        return {"error": "storage outcome unavailable"}
    return {"error": "denied"}


def client_command(broker, conn, msg):
    """Route fixed synthetic record commands for the dedicated workspace UID."""
    command = msg["command"]
    if command == "snapshot":
        return broker.read_snapshot()
    if command == "propose":
        return broker.propose(conn, msg)
    if command == "status":
        return broker.status(conn, msg)
    if command == "commit":
        return broker.commit(conn, msg)
    return {"error": "denied"}


def listener(stack, selector, directory, role, uid):
    """Bind one endpoint and pin its allowed peer UID."""
    path = directory / f"{role}.sock"
    server = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
    server.bind(str(path))
    stack.callback(path.unlink)
    path.chmod(0o600 if role == "operator" else 0o666)
    server.listen(8)
    selector.register(server, selectors.EVENT_READ, (role, uid))


def accept_peer(selector, server, role, uid):
    """Reject UID mismatches before reading any peer-controlled request."""
    conn, _ = server.accept()
    active = sum(key.data == (role, None) for key in selector.get_map().values())
    if peer_uid(conn) != uid or active >= 8:
        conn.close()
        return
    conn.setblocking(False)
    selector.register(conn, selectors.EVENT_READ, (role, None))


def serve_peer(selector, broker, conn, role):
    """Handle one packet, releasing session state on EOF or transport error."""
    try:
        packet = conn.recv(PACKET_LIMIT + 1)
        if packet:
            reply(conn, **dispatch(broker, conn, role, packet))
            return
    except OSError:
        pass
    broker.disconnect(conn)
    selector.unregister(conn)
    conn.close()


def state_database(directory, client_uid):
    """Require private state under an operator-owned directory."""
    owner = os.geteuid()
    state = directory.stat()
    if not 0 <= client_uid < 2**32 - 1 or client_uid == owner:
        raise ValueError("require a distinct client UID")
    if state.st_uid != owner or stat.S_IMODE(state.st_mode) != 0o711:
        raise ValueError("require an operator-owned mode 0711 directory and a distinct client UID")
    return private_database(directory, owner)


def private_database(directory, owner):
    """Prepare a state directory that only the operator can traverse."""
    private = directory / "private"
    # Fail closed if the stored state directory is not confined to the operator.
    private.mkdir(mode=0o700, exist_ok=True)
    state = private.lstat()
    if state.st_uid != owner or not stat.S_ISDIR(state.st_mode) or stat.S_IMODE(state.st_mode) != 0o700:
        raise ValueError("invalid private state directory")
    return private / "record.sqlite"


def process_ready(selector, broker):
    """Dispatch a batch of ready descriptors."""
    for key, _ in selector.select():
        role, uid = key.data
        if uid is None:
            serve_peer(selector, broker, key.fileobj, role)
        else:
            accept_peer(selector, key.fileobj, role, uid)


def serve(directory, client_uid):
    """Run one broker under the local operator account."""
    database = state_database(directory, client_uid)
    owner = os.geteuid()
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        listener(stack, selector, directory, "operator", owner)
        listener(stack, selector, directory, "client", client_uid)
        initialize(database)
        broker = Broker(database)
        while True:
            process_ready(selector, broker)


def operator_console(directory):
    """Keep the approval connection open while the operator reviews JSON replies."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(10)
        conn.connect(str(directory / "operator.sock"))
        for line in iter(lambda: input("workspace-operator> "), ""):
            if len(line.encode("utf-8")) > PACKET_LIMIT:
                print("Request too large.")
                continue
            conn.send(line.encode("utf-8"))
            print(json.dumps(json.loads(conn.recv(PACKET_LIMIT)), ensure_ascii=True))


def main():
    """Launch the broker against an explicitly selected local state directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--client-uid", type=int)
    mode.add_argument("--operator", action="store_true")
    args = parser.parse_args()
    try:
        directory = args.directory.resolve(strict=True)
        if args.operator:
            operator_console(directory)
        else:
            serve(directory, args.client_uid)
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    main()
