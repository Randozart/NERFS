#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mount a caller-owned native node database through the standalone FUSE adapter."""

import argparse
import json
import os
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
from pathlib import Path

import workspace_nodes as nodes
import workspace_nodes_rpc as rpc

PACKET_LIMIT = 16384


def check_native_read(store, request):
    """Revalidate that the name for a held handle still exists."""
    if set(request) != {"command", "resource", "operation", "name"}:
        raise ValueError("unexpected read check")
    if request["resource"] != "node" or request["operation"] != "read":
        raise ValueError("unexpected read check")
    if store.snapshot(request["name"]) is None:
        raise LookupError("node not found")
    return {"allowed": True}


def dispatch(store, request):
    """Apply one native operation using the existing node protocol and policy."""
    command = request.get("command")
    if command == "node_list" and set(request) == {"command"}:
        return rpc.list_message(store)
    if command == "node_snapshot":
        return rpc.snapshot_message(store, request)
    if command == "read_check":
        return check_native_read(store, request)
    if command == "native_mutation":
        proposal = rpc.parse_node_proposal({**request, "command": "node_propose"})
        return {"generation": rpc.apply_node_proposal(store, proposal)}
    raise ValueError("invalid native node command")


def reply_for(store, packet):
    """Translate malformed requests and storage outcomes to adapter results."""
    try:
        if not packet or len(packet) >= PACKET_LIMIT:
            raise ValueError("invalid packet")
        request = json.loads(packet)
        if not isinstance(request, dict):
            raise TypeError("invalid request")
        reply = dispatch(store, request)
    except nodes.GenerationConflict:
        reply = {"error": "conflict"}
    except LookupError:
        reply = {"error": "not_found"}
    except (ValueError, TypeError):
        reply = {"error": "invalid"}
    except sqlite3.Error:
        reply = {"error": "storage outcome unavailable"}
    encoded = json.dumps(reply, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) >= PACKET_LIMIT:
        return b'{"error":"storage outcome unavailable"}'
    return encoded


def serve_connection(store, connection):
    """Serve one bounded request from a process owned by the mount UID."""
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _, uid, _ = struct.unpack("3i", credentials)
    if uid != os.getuid():
        return
    connection.settimeout(1)
    try:
        data = connection.recv(PACKET_LIMIT)
        connection.sendall(reply_for(store, data))
    except OSError:
        return


def serve_mount(store, mountpoint, adapter):
    """Keep the private socket alive exactly as long as the adapter."""
    with tempfile.TemporaryDirectory(prefix="nerfs-native-") as directory, socket.socket(
        socket.AF_UNIX, socket.SOCK_SEQPACKET
    ) as listener:
        endpoint = Path(directory) / "nodes.sock"
        listener.bind(str(endpoint))
        listener.listen(32)
        listener.settimeout(0.25)
        environment = os.environ.copy()
        environment.pop("NERFS_SESSION_TOKEN_FD", None)
        with subprocess.Popen([adapter, endpoint, mountpoint], env=environment) as process:
            try:
                while process.poll() is None:
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with connection:
                        serve_connection(store, connection)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
            return process.wait()


def interrupted(_signum, _frame):
    """Give the adapter a chance to unmount on launcher termination."""
    raise KeyboardInterrupt


def main():
    """Run the installed native filesystem entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("mountpoint", type=Path)
    args = parser.parse_args()
    adapter = Path(__file__).resolve().with_name("nerfs-native-adapter")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        raise SystemExit(serve_mount(nodes.Storage(args.database.resolve()), args.mountpoint, adapter))
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, sqlite3.Error, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
