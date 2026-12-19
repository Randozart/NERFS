#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Broker synthetic record operations using Briev-owned authorization state."""

import argparse
import json
import os
import select
import selectors
import signal
import socket
import sqlite3
import stat
import struct
import time
from contextlib import ExitStack
from pathlib import Path

import workspace_policy as policy
from workspace_record import (
    GenerationConflict,
    committed_generation,
    initialize,
    replace,
    snapshot,
)

PACKET_LIMIT = 16384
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


class PeerRegistry:
    """Map Briev connection tokens to live kernel-authenticated Unix peers."""

    def __init__(self):
        """Start with no accepted peer connections."""
        self.connections = {}
        self.by_conn = {}
        self.next_connection = 0

    def attach(self, conn):
        """Assign one positive adapter token to a kernel-authenticated peer."""
        self.next_connection += 1
        connection_id = self.next_connection
        self.connections[connection_id] = conn
        self.by_conn[id(conn)] = connection_id
        return connection_id

    def conn_id(self, conn):
        """Resolve the adapter token for an accepted connection."""
        return self.by_conn.get(id(conn), 0)

    def is_open(self, connection_id):
        """Translate one adapter token into a host liveness fact for Briev."""
        conn = self.connections.get(connection_id)
        return 1 if conn is not None and connected(conn) else 0

    def open_flags(self):
        """Read bound peer tokens from Briev and report their socket liveness."""
        return self.is_open(policy.ws_owner()), self.is_open(policy.ws_approver())

    def disconnect(self, conn):
        """Remove one peer and let Briev withdraw any authority bound to it."""
        connection_id = self.by_conn.pop(id(conn), 0)
        if connection_id:
            self.connections.pop(connection_id, None)
            policy.ws_disconnect(connection_id)


class Broker:
    """Adapt Unix peers and SQLite to the compiled Briev authorization policy."""

    def __init__(self, database):
        """Start with no pending request or grant, regardless of past receipts."""
        self.database = database
        self.peers = PeerRegistry()
        policy.ws_reset()

    def observe(self, now):
        """Let Briev expire authority or clear it on a disconnected endpoint."""
        owner_open, approver_open = self.peers.open_flags()
        policy.ws_observe(now, owner_open, approver_open)

    def disconnect(self, conn):
        """Withdraw authority bound to a connection when its endpoint closes."""
        self.peers.disconnect(conn)

    def propose(self, conn, msg, now):
        """Hold exactly one validated write for operator inspection."""
        owner = self.peers.conn_id(conn)
        if owner == 0:
            raise PermissionError("connection is not attached")
        operation = msg["operation"]
        if not isinstance(operation, str):
            raise ValueError("expected operation ID")
        expected = msg["expected"]
        if type(expected) is not int:
            raise ValueError("expected integer generation")
        encoded = msg["contents"]
        if not isinstance(encoded, str):
            raise TypeError("expected hex contents")
        payload_hex = bytes.fromhex(encoded).hex().encode("ascii")
        number = policy.ws_propose(
            now, owner, policy.encode_operation(operation), expected, payload_hex
        )
        if number <= 0:
            raise ValueError("another request is pending or invalid request")
        return {"request": number}

    def status(self, conn, msg, now):
        """Allow the submitting socket to wait for operator approval."""
        owner = self.peers.conn_id(conn)
        number = msg["request"]
        if owner == 0 or type(number) is not int:
            raise PermissionError("no matching request")
        owner_open, approver_open = self.peers.open_flags()
        state = policy.ws_status(owner, number, now, owner_open, approver_open)
        if state < 0:
            raise PermissionError("no matching request")
        return {"approved": state == 1}

    def read_snapshot(self):
        """Return the public synthetic record and its current generation."""
        generation, contents = snapshot(self.database)
        return {"generation": generation, "contents": contents.hex()}

    def commit_admit(self):
        """Recheck armed authority immediately from current host facts."""
        owner_open, approver_open = self.peers.open_flags()
        return policy.ws_commit_check(now_ns(), owner_open, approver_open) == 1

    def commit(self, conn, msg, now):
        """Consume the exact approved request and return the durable generation."""
        owner = self.peers.conn_id(conn)
        number = msg["request"]
        if owner == 0 or type(number) is not int:
            raise PermissionError("no matching request")
        owner_open, approver_open = self.peers.open_flags()
        if policy.ws_commit_begin(owner, number, now, owner_open, approver_open) != 1:
            raise PermissionError("request is unapproved, expired or disconnected")
        operation = policy.decode_operation(policy.ws_operation())
        contents = policy.decode_payload(policy.ws_payload())
        expected = policy.ws_expected()
        try:
            generation = replace(
                self.database, operation, expected, contents, self.commit_admit
            )
        finally:
            policy.ws_commit_end()
        return {"generation": generation}

    def operator(self, conn, msg, now):
        """Display, approve or withdraw an exact proposal, or recover a receipt."""
        command = msg["command"]
        if command == "receipt":
            return {"generation": committed_generation(self.database, msg["operation"])}
        if command == "inspect":
            return self.inspect()
        return self.decide(conn, command, msg["request"], now)

    def inspect(self):
        """Project the Briev-owned pending or approved request to the operator."""
        if policy.ws_phase() == 0:
            return {"request": None}
        return {
            "request": policy.ws_request(),
            "operation": policy.decode_operation(policy.ws_operation()),
            "expected": policy.ws_expected(),
            "contents": policy.ws_payload().decode("ascii"),
            "deadline_ns": policy.ws_inspect_deadline(),
        }

    def withdraw(self, number, now):
        """Withdraw the exact pending or approved request through Briev policy."""
        if policy.ws_revoke(number, now) != 1:
            raise PermissionError("no matching request")
        return {}

    def approve_operator(self, conn, number, now):
        """Bind the operator connection and start the Briev-owned lease."""
        operator = self.peers.conn_id(conn)
        if operator == 0:
            raise PermissionError("approval unavailable")
        owner_open, _ = self.peers.open_flags()
        deadline = policy.ws_approve(operator, number, now, owner_open)
        if deadline <= 0:
            raise PermissionError("approval unavailable")
        return {"deadline_ns": deadline}

    def decide(self, conn, command, number, now):
        """Route operator approval or withdrawal to the Briev policy."""
        if type(number) is not int:
            raise PermissionError("no matching request")
        if command == "revoke":
            return self.withdraw(number, now)
        if command == "approve":
            return self.approve_operator(conn, number, now)
        raise PermissionError("approval unavailable")


def dispatch(broker, conn, role, packet):
    """Apply only the commands available on the authenticated endpoint."""
    try:
        if len(packet) > PACKET_LIMIT:
            raise ValueError("request too large")
        msg = json.loads(packet)
        now = now_ns()
        broker.observe(now)
        if role == "operator":
            return broker.operator(conn, msg, now)
        return client_command(broker, conn, msg, now)
    except PermissionError:
        return {"error": "denied"}
    except GenerationConflict:
        return {"error": "conflict"}
    except (ValueError, KeyError, TypeError, RecursionError):
        return {"error": "invalid"}
    except sqlite3.Error:
        return {"error": "storage outcome unavailable"}
    return {"error": "denied"}


def client_command(broker, conn, msg, now):
    """Route fixed synthetic record commands for the dedicated workspace UID."""
    command = msg["command"]
    if command == "snapshot":
        return broker.read_snapshot()
    if command == "propose":
        return broker.propose(conn, msg, now)
    if command == "status":
        return broker.status(conn, msg, now)
    if command == "commit":
        return broker.commit(conn, msg, now)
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


def accept_peer(selector, broker, server, role, uid):
    """Reject UID mismatches before reading any peer-controlled request."""
    conn, _ = server.accept()
    active = sum(key.data == (role, None) for key in selector.get_map().values())
    if peer_uid(conn) != uid or active >= 8:
        conn.close()
        return
    conn.setblocking(False)
    broker.peers.attach(conn)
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
            accept_peer(selector, broker, key.fileobj, role, uid)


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
        # A second interrupt during interpreter shutdown must not turn a
        # clean stop into a failed process exit.
        signal.signal(signal.SIGINT, signal.SIG_IGN)


if __name__ == "__main__":
    main()
