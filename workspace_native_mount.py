#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mount a caller-owned native node database through the standalone FUSE adapter."""

import argparse
import errno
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
    if command == "graph_snapshot":
        return graph_snapshot(store, request)
    if command == "graph_replace":
        return graph_replace(store, request)
    if command == "graph_namespace":
        return graph_namespace(store, request)
    if command in {"tree_list", "tree_stat", "tree_open", "tree_commit"}:
        return tree_request(store, request, command)
    raise ValueError("invalid native node command")


def validate_namespace_target(kind, target, no_replace):
    """Allow a target and replacement flag only on a rename."""
    if type(no_replace) is not bool:
        raise ValueError("invalid graph rename fields")
    if kind == nodes.RENAME:
        if not isinstance(target, str):
            raise TypeError("rename requires a destination name")
        return
    if target is not None or no_replace:
        raise ValueError("unexpected graph rename fields")


def graph_namespace(store, request):
    """Validate the graph namespace request before opening a write transaction."""
    if set(request) != {"command", "kind", "operation", "source", "target", "no_replace"}:
        raise ValueError("invalid graph namespace fields")
    kind, target, no_replace = request["kind"], request["target"], request["no_replace"]
    if type(kind) is not int or kind not in {nodes.CREATE, nodes.RENAME, nodes.DELETE,
                                           nodes.MKDIR, nodes.RMDIR}:
        raise ValueError("invalid graph namespace kind")
    validate_namespace_target(kind, target, no_replace)
    change = nodes.NamespaceRequest(kind, request["source"], target, no_replace)
    generation, revision = store.graph_namespace(request["operation"], change)
    return {"generation": generation, "revision": revision}


def graph_snapshot(store, request):
    """Read a named object and revision for a graph handle."""
    if set(request) != {"command", "name"}:
        raise ValueError("invalid graph snapshot request")
    row = store.graph_snapshot(request["name"])
    if row is None:
        raise LookupError("node not found")
    generation, contents, revision = row
    return {"generation": generation, "contents": contents.hex(), "revision": revision}


def tree_request(store, request, command):
    """Dispatch the graph tree's stat, list, open and commit requests."""
    if command == "tree_commit":
        return tree_commit(store, request)
    if set(request) != {"command", "name"} and not (
        command == "tree_open" and set(request) == {"command", "name", "revision"}
    ):
        raise ValueError("invalid graph tree fields")
    path = request["name"]
    if command == "tree_stat":
        directory, length = nodes.graph_stat(store, path)
        return {"directory": directory, "length": length}
    if command == "tree_open":
        identity, version, generation, contents = nodes.GraphObjects(store.path).graph_open(path, request.get("revision"))
        return {"identity": identity, "revision": version, "generation": generation,
                "contents": contents.hex()}
    return {"nodes": [
        {"name": name, "generation": generation, "length": length}
        for name, generation, length in nodes.graph_listing(store, path)
    ]}


def tree_commit(store, request):
    """Commit through a stable object ID and its pinned content version."""
    if set(request) != {"command", "identity", "revision", "operation", "contents"}:
        raise ValueError("invalid graph commit fields")
    identity, version = request["identity"], request["revision"]
    nodes._require_int(identity, "identity")
    nodes._require_int(version, "revision")
    if not 0 < identity < 1 << 63 or not 0 <= version < (1 << 63) - 1:
        raise ValueError("invalid graph identity or version")
    if len(request["contents"]) > 2 * nodes.MAX_NODE_BYTES:
        raise ValueError("invalid contents length")
    generation = nodes.GraphObjects(store.path).graph_commit(
        request["operation"], identity, version, bytes.fromhex(request["contents"])
    )
    return {"generation": generation, "revision": version + 1}


def graph_replace(store, request):
    """Commit through a revision-pinned graph handle."""
    fields = {**request, "command": "node_propose", "kind": "replace"}
    revision = fields.pop("revision", None)
    if not isinstance(revision, int) or isinstance(revision, bool) or not 0 <= revision < (1 << 63) - 1:
        raise ValueError("invalid graph revision")
    proposal = rpc.parse_node_proposal(fields)
    change = nodes.NodeRequest(proposal.source, expected=proposal.expected,
                               contents=proposal.contents, revision=revision)
    generation = store.apply(nodes.REPLACE, proposal.operation, change)
    return {"generation": generation, "revision": revision + 1}


def reply_for(store, packet):
    """Translate malformed requests and storage outcomes to adapter results."""
    try:
        if not packet or len(packet) >= PACKET_LIMIT:
            raise ValueError("invalid packet")
        request = json.loads(packet)
        if not isinstance(request, dict):
            raise TypeError("invalid request")
        reply = dispatch(store, request)
    except nodes.NameOccupied:
        reply = {"error": "exists"}
    except nodes.GenerationConflict:
        reply = {"error": "conflict"}
    except LookupError:
        reply = {"error": "not_found"}
    except (ValueError, TypeError, KeyError):
        reply = {"error": "invalid"}
    except OSError as error:
        reply = {"error": {errno.ENOTDIR: "not_directory", errno.EISDIR: "is_directory",
                           errno.ENOTEMPTY: "not_empty"}.get(error.errno, "storage outcome unavailable")}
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


def serve_mount(store, mountpoint, adapter, manifest=None):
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
        command = [adapter, endpoint, mountpoint]
        if manifest is not None:
            command = [adapter, manifest, mountpoint, "--native", endpoint]
        with subprocess.Popen(command, env=environment) as process:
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
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    adapter = Path(__file__).resolve().with_name("nerfs-native-adapter")
    if args.manifest is not None:
        adapter = adapter.parent.parent.parent / "bin" / "nerfs-mount"
        if not adapter.is_file():
            adapter = Path(__file__).resolve().with_name("nerfs-mount")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        store = nodes.Storage(args.database.resolve())
        raise SystemExit(serve_mount(store, args.mountpoint, adapter, args.manifest))
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, sqlite3.Error, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
