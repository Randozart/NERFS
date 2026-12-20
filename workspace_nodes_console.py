#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Operate on a synthetic multi-node workspace store from a terminal."""

import argparse
import json
import sys
from pathlib import Path

from workspace_nodes import MAX_NODE_BYTES, GenerationConflict, Storage


def read_payload(path):
    """Read one bounded input file for a Briev-validated node operation."""
    with path.open("rb") as source:
        contents = source.read(MAX_NODE_BYTES + 1)
    if len(contents) > MAX_NODE_BYTES:
        raise ValueError(f"node exceeds {MAX_NODE_BYTES} bytes")
    return contents


def report_generation(generation):
    """Print a durable result generation."""
    print(f"Result generation {generation}.")


def run_mutation(store, args):
    """Dispatch one durable storage mutation from parsed arguments."""
    if args.command == "create":
        return store.create(args.operation, args.name, read_payload(args.source))
    if args.command == "replace":
        return store.replace(
            args.operation, args.name, args.expected, read_payload(args.source)
        )
    if args.command == "append":
        return store.append(
            args.operation, args.name, args.expected, read_payload(args.source)
        )
    if args.command == "truncate":
        return store.truncate(args.operation, args.name, args.expected, args.length)
    if args.command == "rename":
        return store.rename(args.operation, args.name, args.expected, args.new_name)
    return store.delete(args.operation, args.name, args.expected)


def print_snapshot(store, name):
    """Write one node's raw bytes to stdout, rejecting an absent node."""
    snapshot = store.snapshot(name)
    if snapshot is None:
        raise ValueError("node not found")
    sys.stdout.buffer.write(snapshot[1])


def encode_projection(entries):
    """Serialize a projection only when it fits the mount's input bounds."""
    if len(entries) >= 256:
        raise ValueError("projection supports at most 255 entries")
    manifest = json.dumps(
        entries, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    if len(manifest) > 1024 * 1024:
        raise ValueError("projection manifest exceeds 1 MiB")
    return manifest


def export_view(store):
    """Serialize a coherent node snapshot as a bounded projection manifest."""
    rows = store.projection_rows(256)
    if any(len(name.encode("utf-8")) > 255 for name, _ in rows):
        raise ValueError("projection names must fit one Linux path component")
    return encode_projection([[f"/{name}", "hex", contents.hex()] for name, contents in rows])


def export_history(store):
    """Project retained snapshots as individually browsable directories."""
    entries = [["/history"]]
    for name, manifest in store.view_history(256):
        if len(name.encode("utf-8")) > 255:
            raise ValueError("snapshot names must fit one Linux path component")
        root = f"/history/{name}"
        entries.append([root])
        entries.extend([root + path, *fields] for path, *fields in json.loads(manifest))
        if len(entries) >= 256:
            raise ValueError("projection supports at most 255 entries")
    return encode_projection(entries)


def run_query(store, args):
    """Run one read-only node query."""
    if args.command == "cat":
        print_snapshot(store, args.name)
    elif args.command == "list":
        for name, generation, length in store.list_nodes():
            print(f"{name}\t{generation}\t{length}")
    elif args.command == "export-view":
        manifest = export_view(store) if args.snapshot is None else store.saved_view(args.snapshot)
        sys.stdout.buffer.write(manifest)
    elif args.command == "export-history":
        sys.stdout.buffer.write(export_history(store))
    elif args.command == "save-view":
        store.save_view(args.name, export_view(store))
    elif args.command == "list-views":
        for name in store.saved_views():
            print(name)
    elif args.command == "enable-events":
        store.enable_commit_events()
    elif args.command == "events":
        fields = ("sequence", "operation", "kind", "generation", "source", "target")
        for row in store.commit_events():
            print(json.dumps({"version": 1, **dict(zip(fields, row, strict=True))}))
    elif args.command == "ack-event":
        store.acknowledge_event(args.sequence)
    else:
        generation = store.receipt(args.operation)
        print(
            "No committed receipt."
            if generation is None
            else f"Result generation {generation}."
        )


def arguments():
    """Define the multi-node store command surface."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    create = commands.add_parser("create")
    create.add_argument("operation")
    create.add_argument("name")
    create.add_argument("source", type=Path)
    for command in ("replace", "append"):
        write = commands.add_parser(command)
        write.add_argument("operation")
        write.add_argument("name")
        write.add_argument("expected", type=int)
        write.add_argument("source", type=Path)
    truncate = commands.add_parser("truncate")
    truncate.add_argument("operation")
    truncate.add_argument("name")
    truncate.add_argument("expected", type=int)
    truncate.add_argument("length", type=int)
    rename = commands.add_parser("rename")
    rename.add_argument("operation")
    rename.add_argument("name")
    rename.add_argument("expected", type=int)
    rename.add_argument("new_name")
    delete = commands.add_parser("delete")
    delete.add_argument("operation")
    delete.add_argument("name")
    delete.add_argument("expected", type=int)
    cat = commands.add_parser("cat")
    cat.add_argument("name")
    commands.add_parser("list")
    commands.add_parser("export-view").add_argument("--snapshot")
    commands.add_parser("save-view").add_argument("name")
    commands.add_parser("list-views")
    commands.add_parser("export-history")
    commands.add_parser("enable-events")
    commands.add_parser("events")
    commands.add_parser("ack-event").add_argument("sequence", type=int)
    commands.add_parser("fork-view").add_argument("branch", type=Path)
    commands.add_parser("merge-view").add_argument("branch", type=Path)
    receipt = commands.add_parser("receipt")
    receipt.add_argument("operation")
    return parser.parse_args()


def main():
    """Apply one operation and report errors without hiding the exit code."""
    args = arguments()
    try:
        store = Storage(args.database.resolve())
        if args.command == "init":
            print("Initialized synthetic node store.")
        elif args.command == "fork-view":
            store.fork(args.branch)
        elif args.command == "merge-view":
            print(f"Merged {store.merge(args.branch)} changes.")
        elif args.command in {
            "cat", "list", "receipt", "export-view", "save-view", "list-views",
            "export-history", "enable-events", "events", "ack-event",
        }:
            run_query(store, args)
        else:
            report_generation(run_mutation(store, args))
    except (OSError, ValueError, GenerationConflict) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
