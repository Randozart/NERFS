# SPDX-License-Identifier: GPL-2.0-only
"""SQLite adapter for Briev-owned multi-node synthetic storage policy."""

import ctypes
import errno
import json
import os
import sqlite3
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p

CREATE = 1
REPLACE = 2
APPEND = 3
TRUNCATE = 4
RENAME = 5
DELETE = 6
MKDIR = 7
RMDIR = 8


class GenerationConflict(ValueError):
    """The node changed since the caller took its snapshot."""


class NameOccupied(ValueError):
    """A namespace request required the destination to be absent."""


@dataclass(frozen=True)
class NodeRequest:
    """One normalized request passed from a Storage method to Briev policy."""

    source: str
    target: str | None = None
    expected: int = 0
    length: int = 0
    contents: bytes | None = None
    revision: int | None = None


@dataclass(frozen=True)
class NamespaceRequest:
    """Names and replacement policy for one graph namespace operation."""

    kind: int
    source: str
    target: str | None
    no_replace: bool


def _library_path():
    """Locate the compiled Briev node policy library."""
    candidates = []
    configured = os.environ.get("NERFS_NODES_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-nodes.so", here / "nodes.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")
    candidates.append(Path(build_dir) / "nodes.so")
    candidates.append(Path("/scratch/briev-builds/nerfs/nodes.so"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "node policy library not found; build nodes.so and set NERFS_NODES_LIB"
    )


def _signature(library, name, arguments, result):
    """Bind one exported Briev function with an explicit C ABI."""
    function = getattr(library, name)
    function.argtypes = arguments
    function.restype = result
    return function


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))
_lib.__briev_init_state.argtypes = []
_lib.__briev_init_state.restype = ctypes.c_void_p
_lib.__briev_init_state()

_request_key = _signature(
    _lib, "nerfs_nodes_request_key",
    [I64, CSTR, CSTR, CSTR, I64, I64, CSTR], ctypes.c_void_p,
)
_valid_name = _signature(_lib, "nerfs_nodes_valid_name", [CSTR], I64)
_valid_operation = _signature(_lib, "nerfs_nodes_valid_operation", [CSTR], I64)
_max_bytes = _signature(_lib, "nerfs_nodes_max_bytes", [], I64)
_replay = _signature(_lib, "nerfs_nodes_replay", [I64, CSTR, CSTR], I64)
_decide = _signature(_lib, "nerfs_nodes_decide", [I64] * 7, I64)
_result_generation = _signature(_lib, "nerfs_nodes_result_generation", [I64, I64], I64)
_merge_choice = _signature(_lib, "nerfs_nodes_merge_choice", [I64, I64, I64], I64)
_observes = _signature(_lib, "nerfs_nodes_observes", [I64] * 5, I64)
_graph_rename = _signature(_lib, "nerfs_nodes_graph_rename", [I64, I64], I64)
_graph_version = _signature(_lib, "nerfs_nodes_graph_version", [I64, I64], I64)

MAX_NODE_BYTES = _max_bytes()


def _text(pointer):
    """Copy a Briev-owned NUL-terminated ASCII string into Python bytes."""
    return ctypes.string_at(pointer) if pointer else b""


def _encode_text(value, label):
    """Encode one validated Briev text field as lowercase UTF-8 hex."""
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    return value.encode("utf-8").hex().encode("ascii")


def _encode_payload(contents):
    """Encode raw node bytes as lowercase hex, or empty bytes for absent data."""
    if contents is None:
        return b""
    if not isinstance(contents, bytes):
        raise TypeError("node contents must be bytes")
    return contents.hex().encode("ascii")


def validate_name(name):
    """Reject names outside the Briev node-name contract."""
    if _valid_name(_encode_text(name, "name")) != 1:
        raise ValueError("invalid node name")
    return name


def validate_operation(operation):
    """Reject operation IDs outside the Briev operation contract."""
    if _valid_operation(_encode_text(operation, "operation")) != 1:
        raise ValueError("invalid operation ID")
    return operation


def _require_int(value, label):
    """Require an actual integer and reject bools or other coercible types."""
    if type(value) is not int:
        raise TypeError(f"{label} must be an integer")


def _require_optional(value, expected, message):
    """Allow None or require one concrete Python type."""
    if value is not None and not isinstance(value, expected):
        raise TypeError(message)


def _require_bytes(contents):
    """Require concrete bytes for create, replace and append payloads."""
    if not isinstance(contents, bytes):
        raise TypeError("node contents must be bytes")
    return contents


def _validate_request_types(request):
    """Reject Python value types that cannot cross the Briev ABI."""
    _require_int(request.expected, "expected")
    _require_int(request.length, "length")
    if not isinstance(request.source, str):
        raise TypeError("source must be a string")
    _require_optional(request.target, str, "target must be a string")
    _require_optional(request.contents, bytes, "node contents must be bytes")


def _revision_suffix(revision):
    """Encode an optional validated name revision for the durable receipt."""
    if revision is None:
        return b""
    _require_int(revision, "revision")
    if not 0 <= revision < (1 << 63) - 1:
        raise ValueError("invalid graph revision")
    return f"|revision:{revision}".encode("ascii")


def _prepare_request(kind, operation, request):
    """Validate one request and obtain its Briev-owned canonical key."""
    if type(kind) is not int:
        raise TypeError("kind must be an integer")
    if not isinstance(request, NodeRequest):
        raise TypeError("request must be a NodeRequest")
    _validate_request_types(request)
    operation_hex = _encode_text(operation, "operation")
    source_hex = _encode_text(request.source, "source")
    target_hex = b"" if request.target is None else _encode_text(request.target, "target")
    payload_hex = _encode_payload(request.contents)
    pointer = _request_key(
        kind, operation_hex, source_hex, target_hex,
        request.expected, request.length, payload_hex,
    )
    request_key = _text(pointer)
    if not request_key:
        raise ValueError("invalid node request")
    return request_key + _revision_suffix(request.revision)


def canonical_key(kind, operation, request):
    """Return the Briev-owned canonical request key without mutating storage."""
    return _prepare_request(kind, operation, request)


def _connect(path):
    """Open one bounded SQLite connection for a storage operation."""
    return sqlite3.connect(path, timeout=10)


_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS node (
    name TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    contents BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS node_receipt (
    operation TEXT PRIMARY KEY NOT NULL,
    request_key TEXT NOT NULL,
    result_generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS node_revision (
    name TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 1)
);
CREATE TABLE IF NOT EXISTS node_create_revision (
    operation TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS graph_directory (
    path TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS graph_directory_base (
    path TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS graph_directory_baseline (
    present INTEGER PRIMARY KEY CHECK (present = 1)
);
CREATE TABLE IF NOT EXISTS graph_identity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS node_view (
    name TEXT PRIMARY KEY NOT NULL,
    manifest BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS node_commit_observer (
    enabled INTEGER PRIMARY KEY CHECK (enabled = 1)
);
CREATE TABLE IF NOT EXISTS node_commit_rule (
    kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 6),
    name TEXT NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE IF NOT EXISTS graph_commit_rule (
    kind INTEGER NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE IF NOT EXISTS node_commit_event (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    operation TEXT NOT NULL UNIQUE,
    kind INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    source TEXT NOT NULL,
    target TEXT
);
CREATE TABLE IF NOT EXISTS node_branch (
    source TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS node_branch_base (
    name TEXT PRIMARY KEY NOT NULL,
    contents BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS node_sparse_branch (
    enabled INTEGER PRIMARY KEY CHECK (enabled = 1)
);
CREATE TABLE IF NOT EXISTS node_tombstone (
    name TEXT PRIMARY KEY NOT NULL
);
CREATE VIEW IF NOT EXISTS node_visible AS
    SELECT name, generation, contents FROM node
    UNION ALL
    SELECT base.name, 1, base.contents
    FROM node_branch_base AS base
    WHERE EXISTS (SELECT 1 FROM node_sparse_branch)
      AND NOT EXISTS (SELECT 1 FROM node WHERE name = base.name)
      AND NOT EXISTS (SELECT 1 FROM node_tombstone WHERE name = base.name);
COMMIT;
"""


def initialize(path):
    """Create or upgrade the node store schema in a single transaction."""
    with closing(_connect(path)) as db:
        db.executescript(_SCHEMA)


def _node_row(db, name):
    """Read one node generation and its exact bytes."""
    row = db.execute(
        "SELECT generation, contents FROM node_visible WHERE name = ?", (name,)
    ).fetchone()
    if row is None:
        return None
    return row[0], bytes(row[1])


def _replay_if_recorded(db, operation, request_key):
    """Return a recorded result for an exact replay, or None when new."""
    row = db.execute(
        "SELECT request_key, result_generation FROM node_receipt WHERE operation = ?",
        (operation,),
    ).fetchone()
    stored_key = b"" if row is None else row[0].encode("ascii")
    result = _replay(0 if row is None else 1, stored_key, request_key)
    if result == -1:
        raise ValueError("operation ID already used")
    if result == -2:
        raise ValueError("invalid node receipt state")
    return None if result == 0 else row[1]


def _decision_facts(request, source_row, target_exists):
    """Project database rows into the integer facts Briev decides on."""
    source_exists = 0 if source_row is None else 1
    source_generation = 0 if source_row is None else source_row[0]
    current_length = 0 if source_row is None else len(source_row[1])
    addition_length = 0 if request.contents is None else len(request.contents)
    return (
        source_exists, source_generation, target_exists,
        current_length, addition_length,
    )


def _authorize(kind, request, source_row, target_exists):
    """Ask Briev to admit or reject one mutation from durable host facts."""
    facts = _decision_facts(request, source_row, target_exists)
    decision = _decide(kind, request.expected, *facts)
    if decision == -1:
        raise GenerationConflict("node generation changed")
    if decision != 0:
        raise ValueError("invalid node transition")


def _result(kind, expected):
    """Ask Briev for the generation a successful transition produces."""
    generation = _result_generation(kind, expected)
    if generation < 0:
        raise ValueError("invalid result generation")
    return generation


def _insert_node(db, name, generation, contents):
    """Insert a previously absent node, converting a race to a conflict."""
    try:
        db.execute(
            "INSERT INTO node(name, generation, contents) VALUES (?, ?, ?)",
            (name, generation, contents),
        )
    except sqlite3.IntegrityError as error:
        raise GenerationConflict("node already exists") from error


def _update_node(db, name, expected, generation, contents):
    """Replace an overlay row or copy an inherited row up on its first edit."""
    updated = db.execute(
        """INSERT INTO node (name, generation, contents)
           SELECT name, ?, ? FROM node_visible WHERE name = ? AND generation = ?
           ON CONFLICT(name) DO UPDATE SET generation = excluded.generation,
                                           contents = excluded.contents""",
        (generation, contents, name, expected)
    )
    if updated.rowcount != 1:
        raise GenerationConflict("node generation changed")


def _rename_node(db, request, source_row, generation):
    """Move one node atomically after Briev verified target absence."""
    contents = source_row[1]
    _insert_node(db, request.target, generation, contents)
    _delete_node(db, request)


def _delete_node(db, request):
    """Remove a visible node and mask any inherited bytes under its name."""
    row = _node_row(db, request.source)
    if row is None or row[0] != request.expected:
        raise GenerationConflict("node generation changed")
    db.execute(
        """INSERT OR IGNORE INTO node_tombstone
           SELECT name FROM node_branch_base
           WHERE name = ? AND EXISTS (SELECT 1 FROM node_sparse_branch)""",
        (request.source,),
    )
    db.execute("DELETE FROM node WHERE name = ?", (request.source,))


def _apply_create(db, request, source_row, generation):
    """Insert one new node with the caller's exact bytes."""
    _insert_node(db, request.source, generation, request.contents)


def _apply_replace(db, request, source_row, generation):
    """Replace one node's contents when Briev admitted the generation."""
    _update_node(db, request.source, request.expected, generation, request.contents)


def _apply_append(db, request, source_row, generation):
    """Append bytes to the existing snapshot when Briev approved the length."""
    combined = source_row[1] + (request.contents or b"")
    _update_node(db, request.source, request.expected, generation, combined)


def _apply_truncate(db, request, source_row, generation):
    """Set the snapshot to an exact length, zero-filling when extending."""
    padded = source_row[1][:request.length].ljust(request.length, b"\x00")
    _update_node(db, request.source, request.expected, generation, padded)


def _apply_rename(db, request, source_row, generation):
    """Move the existing snapshot to the approved destination."""
    _rename_node(db, request, source_row, generation)


def _apply_delete(db, request, source_row, generation):
    """Delete the existing snapshot after Briev confirmed its generation."""
    _delete_node(db, request)


_MUTATIONS = {
    CREATE: _apply_create,
    REPLACE: _apply_replace,
    APPEND: _apply_append,
    TRUNCATE: _apply_truncate,
    RENAME: _apply_rename,
    DELETE: _apply_delete,
}


def _mutate(db, kind, request, source_row, generation):
    """Dispatch the exact storage mutation authorized by Briev."""
    action = _MUTATIONS.get(kind)
    if action is None:
        raise ValueError("invalid node transition")
    action(db, request, source_row, generation)
    if kind == DELETE:
        db.execute("DELETE FROM graph_identity WHERE path = ?", (request.source,))
    elif kind == RENAME:
        db.execute("DELETE FROM graph_identity WHERE path = ?", (request.target,))
        db.execute("UPDATE graph_identity SET path = ? WHERE path = ?",
                   (request.target, request.source))
    elif kind != CREATE:
        db.execute("UPDATE graph_identity SET version = version + 1 WHERE path = ?",
                   (request.source,))
    for name in (request.source, request.target) if kind == RENAME else (request.source,):
        db.execute(
            """INSERT INTO node_revision VALUES (?, 1)
               ON CONFLICT(name) DO UPDATE SET revision = revision + 1""", (name,)
        )


def _check_revision(db, name, revision):
    """Reject writes through a handle pinned before any mutation of its name."""
    if revision is None:
        return
    row = db.execute("SELECT revision FROM node_revision WHERE name = ?", (name,)).fetchone()
    if revision != (row[0] if row else 0):
        raise GenerationConflict("node revision changed")


def _remove_graph_destination(db, target, no_replace):
    """Admit and remove an occupied destination inside the rename transaction."""
    destination = _node_row(db, target)
    if not _graph_rename(destination is not None, no_replace):
        raise NameOccupied("destination already exists")
    if destination:
        _delete_node(db, NodeRequest(target, expected=destination[0]))


def _namespace_source(db, kind, source):
    """Resolve the source or reject an invalid create or missing mutation."""
    row = _node_row(db, source)
    if kind == CREATE and row is not None:
        raise NameOccupied("node already exists")
    if kind != CREATE and row is None:
        raise LookupError("node not found")
    return row


def _namespace_change(db, operation, change):
    """Commit a graph name operation against one locked namespace snapshot."""
    kind, source = change.kind, change.source
    if kind in {MKDIR, RMDIR}:
        return _change_directory(db, operation, change)
    if kind == RENAME and _is_graph_dir(db, source):
        return _move_directory(db, operation, change)
    return _change_file_namespace(db, operation, change)


def _change_file_namespace(db, operation, change):
    """Apply a file create, delete or rename under the namespace lock."""
    kind, source, target = change.kind, change.source, change.target
    _require_graph_parent(db, source)
    if target is not None:
        _require_graph_parent(db, target)
    row = _namespace_source(db, kind, source)
    expected = row[0] if row else 0
    request = NodeRequest(source, target=target, expected=expected,
                          contents=b"" if kind == CREATE else None)
    _authorize(kind, request, row, 0)
    if kind == RENAME and source == target:
        if change.no_replace:
            raise NameOccupied("destination already exists")
        return expected
    if kind == RENAME:
        _remove_graph_destination(db, target, change.no_replace)
    generation = _result(kind, expected)
    _mutate(db, kind, request, row, generation)
    _record_commit_event(db, operation, kind, generation, request)
    return generation


def validate_graph_path(path):
    """Validate each relative path component through the Briev name policy."""
    if not isinstance(path, str):
        raise TypeError("graph path must be a string")
    if len(path.encode("utf-8")) >= 4096:
        raise ValueError("graph path is too long")
    for component in path.split("/"):
        validate_name(component)
        if len(component.encode("utf-8")) > 255:
            raise ValueError("graph component is too long")
    return path


def _is_graph_dir(db, path):
    """Recognize the native root and persisted nested directories."""
    return path == "" or db.execute(
        "SELECT 1 FROM graph_directory WHERE path = ?", (path,)
    ).fetchone() is not None


def _require_graph_parent(db, path):
    """Require a live directory parent and a regular-file name."""
    if not _is_graph_dir(db, path.rpartition("/")[0]):
        raise LookupError("parent directory not found")
    if _is_graph_dir(db, path):
        raise IsADirectoryError(errno.EISDIR, "is a directory", path)


def _change_directory(db, operation, change):
    """Create or remove an empty directory inside the namespace transaction."""
    path = change.source
    if change.kind == MKDIR:
        if _is_graph_dir(db, path) or _node_row(db, path):
            raise NameOccupied("directory name already exists")
        _require_graph_parent(db, path)
        db.execute("INSERT INTO graph_directory VALUES (?)", (path,))
    else:
        _remove_directory(db, path)
    _record_commit_event(db, operation, change.kind, 0, NodeRequest(path))
    return 0


def _remove_directory(db, path):
    """Remove an empty directory without orphaning descendants."""
    if not _is_graph_dir(db, path):
        raise NotADirectoryError(errno.ENOTDIR, "not a directory", path)
    prefix = path + "/"
    child = db.execute(
        """SELECT 1 FROM graph_directory WHERE substr(path, 1, ?) = ?
           UNION ALL SELECT 1 FROM node_visible WHERE substr(name, 1, ?) = ? LIMIT 1""",
        (len(prefix), prefix, len(prefix), prefix),
    ).fetchone()
    if child:
        raise OSError(errno.ENOTEMPTY, "directory is not empty")
    db.execute("DELETE FROM graph_directory WHERE path = ?", (path,))


def _directory_destination(db, source, target, no_replace):
    """Validate a directory destination before changing either subtree."""
    if target.startswith(source + "/"):
        raise ValueError("directory cannot move into itself")
    if not _is_graph_dir(db, target.rpartition("/")[0]):
        raise LookupError("destination parent not found")
    file_exists = _node_row(db, target) is not None
    directory_exists = _is_graph_dir(db, target)
    if not _graph_rename(file_exists or directory_exists, no_replace):
        raise NameOccupied("destination already exists")
    if file_exists:
        raise NotADirectoryError(errno.ENOTDIR, "destination is a file", target)
    if directory_exists:
        _remove_directory(db, target)


def _move_directory(db, operation, change):
    """Move a subtree atomically while retaining its open file identities."""
    source, target = change.source, change.target
    if source == target:
        if change.no_replace:
            raise NameOccupied("destination already exists")
        return 0
    _directory_destination(db, source, target, change.no_replace)
    files, directories = _read_tree(db)
    descendants = [path for path in files if path.startswith(source + "/")]
    subtree = [path for path in directories if path == source or path.startswith(source + "/")]
    for path in subtree + descendants:
        validate_graph_path(target + path[len(source):])
    for path in descendants:
        _relocate_graph_file(db, path, target + path[len(source):])
    db.executemany("DELETE FROM graph_directory WHERE path = ?", ((path,) for path in subtree))
    db.executemany("INSERT INTO graph_directory VALUES (?)",
                   ((target + path[len(source):],) for path in subtree))
    _record_commit_event(db, operation, RENAME, 0, NodeRequest(source, target=target))
    return 0


def _relocate_graph_file(db, source, target):
    """Rebind a file and its stable handle ID to a new name."""
    row = _node_row(db, source)
    request = NodeRequest(source, target=target, expected=row[0])
    _authorize(RENAME, request, row, 0)
    _mutate(db, RENAME, request, row, _result(RENAME, row[0]))


def _identity_row(db, identity, version):
    """Resolve the live name only when the object's content version matches."""
    row = db.execute(
        """SELECT path, generation, contents, version FROM graph_identity
           JOIN node_visible ON path = name WHERE id = ?""",
        (identity,),
    ).fetchone()
    if row is None or not _graph_version(row[3], version):
        raise GenerationConflict("graph object changed or was removed")
    return row[:3]


def graph_listing(store, path):
    """Capture direct child directories and files in one SQLite snapshot."""
    if path:
        validate_graph_path(path)
    prefix = path + "/" if path else ""
    with closing(_connect(store.path)) as db:
        db.execute("BEGIN")
        if not _is_graph_dir(db, path):
            raise NotADirectoryError(errno.ENOTDIR, "not a directory", path)
        return db.execute(
            """WITH entries(path, generation, length) AS (
                   SELECT path, 0, 0 FROM graph_directory
                   UNION ALL SELECT name, generation, length(contents) FROM node_visible
               )
               SELECT substr(path, ? + 1), generation, length FROM entries
               WHERE substr(path, 1, ?) = ? AND length(path) > ?
                 AND instr(substr(path, ? + 1), '/') = 0 ORDER BY path LIMIT 1025""",
            (len(prefix), len(prefix), prefix, len(prefix), len(prefix)),
        ).fetchall()


def graph_stat(store, path):
    """Return one dynamic directory or file's type and size."""
    validate_graph_path(path)
    with closing(_connect(store.path)) as db:
        db.execute("BEGIN")
        if _is_graph_dir(db, path):
            return True, 0
        row = _node_row(db, path)
        if row is None:
            raise LookupError("file not found")
        return False, len(row[1])


def _read_tree(db):
    """Read the visible files and explicit directory paths from one snapshot."""
    files = dict(db.execute("SELECT name, contents FROM node_visible"))
    directories = {row[0] for row in db.execute("SELECT path FROM graph_directory")}
    return files, directories


def _record_receipt(db, operation, request_key, generation):
    """Persist the Briev-generated key and result in the same transaction."""
    db.execute(
        "INSERT INTO node_receipt(operation, request_key, result_generation) "
        "VALUES (?, ?, ?)",
        (operation, request_key.decode("ascii"), generation),
    )


def _require_admission(admit):
    """Enforce one caller-supplied storage admission boundary."""
    if admit is not None and not admit():
        raise PermissionError("workspace lease closed")


def _commit_selector(rule):
    """Validate a JSON rule and translate its optional name to a database key."""
    if not isinstance(rule, list) or len(rule) != 2:
        raise ValueError("expected [kind, name] commit rule")
    kind, name = rule
    if not isinstance(kind, int) or isinstance(kind, bool) or not 0 <= kind <= RMDIR:
        raise ValueError("invalid commit rule kind")
    if name is None:
        return kind, ""
    return kind, validate_graph_path(name)


def _record_commit_event(db, operation, kind, generation, request):
    """Insert one outbox event if the legacy observer or any rule matches."""
    enabled = db.execute("SELECT 1 FROM node_commit_observer WHERE enabled = 1").fetchone()
    if not enabled and not any(
        _observes(kind, selected, name == "", name == request.source, name == request.target)
        for selected, name in db.execute(
            "SELECT kind, name FROM node_commit_rule UNION ALL SELECT kind, name FROM graph_commit_rule"
        )
    ):
        return
    db.execute(
        """INSERT INTO node_commit_event (operation, kind, generation, source, target)
           VALUES (?, ?, ?, ?, ?)""",
        (operation, kind, generation, request.source, request.target),
    )


def _apply_tree_file(db, name, candidate, operation):
    """Apply a prevalidated file difference under the target writer lock."""
    node = _node_row(db, name)
    current = None if node is None else node[1]
    if current == candidate:
        return
    expected = 0 if node is None else node[0]
    kind = DELETE if candidate is None else CREATE if node is None else REPLACE
    request = NodeRequest(name, expected=expected, contents=candidate)
    _authorize(kind, request, node, 0)
    generation = _result(kind, expected)
    _mutate(db, kind, request, node, generation)
    _record_commit_event(db, operation, kind, generation, request)


def _tree_entries(files, directories):
    """Represent a directory by a marker distinct from bytes and absence."""
    return {**dict.fromkeys(directories, True), **files}


def _validate_tree(entries):
    """Reject file/directory conflicts and orphaned descendants."""
    for path in entries:
        validate_graph_path(path)
        parent = path.rpartition("/")[0]
        if parent and entries.get(parent) is not True:
            raise GenerationConflict(f"branch conflict at {path}: missing directory {parent}")


def _merge_tree(base, current, branch):
    """Compute a three-way tree merge and validate the resulting structure."""
    merged = {}
    for path in base.keys() | current.keys() | branch.keys():
        initial, target, candidate = base.get(path), current.get(path), branch.get(path)
        choice = _merge_choice(candidate == initial, target == initial, candidate == target)
        if choice == -1:
            raise GenerationConflict(f"branch conflict at {path}")
        value = candidate if choice == 1 else target
        if value is not None:
            merged[path] = value
    _validate_tree(merged)
    return merged


def _apply_tree(db, current, desired):
    """Apply a valid tree from leaves upward, then add directories before files."""
    changes = {path for path in current.keys() | desired.keys()
               if current.get(path) != desired.get(path)}
    operation = uuid.uuid4().hex
    _remove_tree_entries(db, current, desired, changes, operation)
    for index, path in enumerate(sorted(changes)):
        if path not in desired:
            continue
        event = f"{operation}:add:{index}"
        if desired[path] is True:
            _change_directory(db, event, NamespaceRequest(MKDIR, path, None, False))
        else:
            _apply_tree_file(db, path, desired[path], event)
    return len(changes)


def _remove_tree_entries(db, current, desired, changes, operation):
    """Remove obsolete entries after their descendants have been removed."""
    for index, path in enumerate(sorted(changes, reverse=True)):
        before, after = current.get(path), desired.get(path)
        event = f"{operation}:remove:{index}"
        if before is True:
            _change_directory(db, event, NamespaceRequest(RMDIR, path, None, False))
        elif before is not None and (after is None or after is True):
            _apply_tree_file(db, path, None, event)


def encode_projection(entries):
    """Serialize a projection only when it fits the mount's input bounds."""
    if len(entries) >= 256:
        raise ValueError("projection supports at most 255 entries")
    manifest = json.dumps(
        entries, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    if len(manifest) > 1024 * 1024:
        raise ValueError("projection manifest exceeds 1 MiB")
    if any(len(entry[0].encode("utf-8")) >= 4096 for entry in entries):
        raise ValueError("projection path exceeds Linux path limit")
    return manifest


def encode_native_view(rows, directories=()):
    """Build a bounded read-only manifest from one set of native objects."""
    entries = _tree_entries(dict(rows), directories)
    _validate_tree(entries)
    return encode_projection([
        [f"/{name}"] if value is True else [f"/{name}", "hex", value.hex()]
        for name, value in sorted(entries.items())
    ])


def _decode_native_view(manifest):
    """Decode and validate a retained native manifest before restoring it."""
    entries = {}
    for path, *fields in json.loads(manifest):
        if not path.startswith("/") or path[1:] in entries:
            raise ValueError("invalid or duplicate snapshot path")
        entries[path[1:]] = _decode_tree_entry(fields)
    _validate_tree(entries)
    return entries


def _decode_tree_entry(fields):
    """Return a directory marker or exact native bytes from one manifest entry."""
    if not fields:
        return True
    if len(fields) == 2 and fields[0] == "hex":
        contents = bytes.fromhex(fields[1])
        if len(contents) > MAX_NODE_BYTES:
            raise ValueError("snapshot file exceeds native size limit")
        return contents
    raise ValueError("snapshot contains a non-native entry")


def _encode_tree_snapshot(db):
    """Apply the manifest bounds before materializing a native tree."""
    rows = db.execute("SELECT name, contents FROM node_visible LIMIT 256").fetchall()
    directories = [row[0] for row in db.execute("SELECT path FROM graph_directory LIMIT 256")]
    return encode_native_view(rows, directories)


def _branch_trees(db, base, edited):
    """Load directory bases while accepting older branches with flat history."""
    has_tree = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'graph_directory'"
    ).fetchone()
    if not has_tree:
        return base, edited
    directories = [row[0] for row in db.execute("SELECT path FROM graph_directory")]
    initial = _branch_directory_baseline(db, base, directories)
    return _tree_entries(base, initial), _tree_entries(edited, directories)


def _branch_directory_baseline(db, base, directories):
    """Distinguish a known empty ancestor from a legacy missing baseline."""
    has_baseline = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'graph_directory_baseline'"
    ).fetchone()
    if has_baseline and db.execute("SELECT 1 FROM graph_directory_baseline").fetchone():
        return [row[0] for row in db.execute("SELECT path FROM graph_directory_base")]
    if directories or any("/" in name for name in base):
        raise ValueError("refork the legacy nested branch to establish a directory baseline")
    return []




def _insert_view(db, name, manifest):
    """Retain a snapshot without overwriting an older name."""
    cursor = db.execute(
        "INSERT INTO node_view VALUES (?, ?) ON CONFLICT(name) DO NOTHING",
        (name, manifest),
    )
    if cursor.rowcount == 0:
        raise ValueError("snapshot already exists")


class Storage:
    """Transactional multi-node synthetic storage with durable receipts."""

    def __init__(self, path):
        """Initialize a node database at the caller-owned path."""
        self.path = str(Path(path))
        initialize(self.path)

    def _execute(self, kind, operation, request, admit=None):
        """Run one serialized operation and apply Briev's decision."""
        validate_operation(operation)
        request_key = _prepare_request(kind, operation, request)
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            # Check authority under the writer lock and again before returning.
            _require_admission(admit)
            replayed = _replay_if_recorded(db, operation, request_key)
            if replayed is not None:
                _require_admission(admit)
                return replayed
            _require_graph_parent(db, request.source)
            source_row = _node_row(db, request.source)
            _check_revision(db, request.source, request.revision)
            target_exists = 0
            if kind == RENAME:
                _require_graph_parent(db, request.target)
                target_exists = 1 if _node_row(db, request.target) is not None else 0
            _authorize(kind, request, source_row, target_exists)
            generation = _result(kind, request.expected)
            _mutate(db, kind, request, source_row, generation)
            _record_receipt(db, operation, request_key, generation)
            _record_commit_event(db, operation, kind, generation, request)
            _require_admission(admit)
            return generation

    def apply(self, kind, operation, request, admit=None):
        """Apply one normalized NodeRequest through Briev-owned policy."""
        return self._execute(kind, operation, request, admit=admit)

    def create(self, operation, name, contents):
        """Create a previously absent node at generation one."""
        payload = _require_bytes(contents)
        return self._execute(CREATE, operation, NodeRequest(name, contents=payload))

    def replace(self, operation, name, expected, contents):
        """Replace one node when its expected generation matches."""
        payload = _require_bytes(contents)
        return self._execute(
            REPLACE, operation, NodeRequest(name, expected=expected, contents=payload)
        )

    def append(self, operation, name, expected, contents):
        """Append bytes to a node when the combined size stays within bounds."""
        payload = _require_bytes(contents)
        return self._execute(
            APPEND, operation, NodeRequest(name, expected=expected, contents=payload)
        )

    def truncate(self, operation, name, expected, length):
        """Set a node to an exact length, zero-filling when extending."""
        return self._execute(
            TRUNCATE, operation, NodeRequest(name, expected=expected, length=length)
        )

    def rename(self, operation, old_name, expected, new_name):
        """Atomically rename a node when the destination is absent."""
        if not isinstance(new_name, str):
            raise TypeError("new_name must be a string")
        return self._execute(
            RENAME, operation,
            NodeRequest(old_name, target=new_name, expected=expected),
        )

    def delete(self, operation, name, expected):
        """Delete a node and record result generation zero."""
        return self._execute(DELETE, operation, NodeRequest(name, expected=expected))

    def snapshot(self, name):
        """Return (generation, bytes) for one node, or None when absent."""
        validate_name(name)
        with closing(_connect(self.path)) as db:
            return _node_row(db, name)

    def graph_snapshot(self, name):
        """Read the content and its name revision in a single SQLite snapshot."""
        validate_name(name)
        with closing(_connect(self.path)) as db:
            return db.execute(
                """SELECT generation, contents, coalesce(revision, 0)
                   FROM node_visible LEFT JOIN node_revision USING (name) WHERE name = ?""",
                (name,),
            ).fetchone()

    def graph_namespace(self, operation, change):
        """Mutate a declared graph directory and record its durable outcome."""
        validate_operation(operation)
        validate_graph_path(change.source)
        if change.target is not None:
            validate_graph_path(change.target)
        key = json.dumps(
            ["graph_namespace", change.kind, change.source, change.target, change.no_replace]
        ).encode("ascii")
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            replay = _replay_if_recorded(db, operation, key)
            if replay is not None:
                revision = db.execute(
                    "SELECT revision FROM node_create_revision WHERE operation = ?", (operation,)
                ).fetchone()
                return replay, revision[0] if revision else 0
            generation = _namespace_change(db, operation, change)
            _record_receipt(db, operation, key, generation)
            revision = 0
            if change.kind == CREATE:
                revision = db.execute(
                    "SELECT revision FROM node_revision WHERE name = ?", (change.source,)
                ).fetchone()[0]
                db.execute("INSERT INTO node_create_revision VALUES (?, ?)", (operation, revision))
            return generation, revision

    def list_nodes(self):
        """Return (name, generation, byte_length) rows in name order."""
        with closing(_connect(self.path)) as db:
            return [
                (row[0], row[1], row[2])
                for row in db.execute(
                    """SELECT name, generation, length(contents) FROM node_visible
                       WHERE instr(name, '/') = 0 ORDER BY name"""
                )
            ]

    def receipt(self, operation):
        """Return a durable result generation, or None when unreceipted."""
        validate_operation(operation)
        with closing(_connect(self.path)) as db:
            row = db.execute(
                "SELECT result_generation FROM node_receipt WHERE operation = ?",
                (operation,),
            ).fetchone()
        return None if row is None else row[0]


class GraphObjects:
    """Pin graph file handles and commit through persistent object identity."""

    def __init__(self, path):
        """Bind to the same initialized native database as the mount."""
        self.path = path

    def graph_open(self, path, revision=None):
        """Allocate or reuse a stable object ID for an existing graph file."""
        validate_graph_path(path)
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            _require_graph_parent(db, path)
            _check_revision(db, path, revision)
            row = _node_row(db, path)
            if row is None:
                raise LookupError("file not found")
            db.execute("INSERT OR IGNORE INTO graph_identity(path) VALUES (?)", (path,))
            identity, version = db.execute(
                "SELECT id, version FROM graph_identity WHERE path = ?", (path,)
            ).fetchone()
            return identity, version, *row

    def graph_commit(self, operation, identity, version, contents):
        """Commit by stable identity, even after its path has changed."""
        validate_operation(operation)
        contents = _require_bytes(contents)
        key = json.dumps(["graph_commit", identity, version, contents.hex()]).encode("ascii")
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            replay = _replay_if_recorded(db, operation, key)
            if replay is not None:
                return replay
            row = _identity_row(db, identity, version)
            path, generation, previous = row
            change = NodeRequest(path, expected=generation, contents=contents)
            _authorize(REPLACE, change, (generation, previous), 0)
            result = _result(REPLACE, generation)
            _mutate(db, REPLACE, change, (generation, previous), result)
            _record_receipt(db, operation, key, result)
            _record_commit_event(db, operation, REPLACE, result, change)
            return result

class Views:
    """Manage named native views, branches and commit-event delivery."""

    def __init__(self, path):
        """Attach view management to one initialized native node store."""
        self.path = Storage(path).path

    def projection(self):
        """Export the visible native tree from one read snapshot."""
        with closing(_connect(self.path)) as db:
            db.execute("BEGIN")
            return _encode_tree_snapshot(db)

    def save_view(self, name, manifest):
        """Publish one immutable snapshot without overwriting an older name."""
        validate_name(name)
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            _insert_view(db, name, manifest)

    def saved_view(self, name):
        """Return the manifest frozen under a snapshot name."""
        validate_name(name)
        with closing(_connect(self.path)) as db:
            row = db.execute("SELECT manifest FROM node_view WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise ValueError("snapshot not found")
        return bytes(row[0])

    def saved_views(self):
        """List retained snapshot names in deterministic order."""
        with closing(_connect(self.path)) as db:
            return [row[0] for row in db.execute("SELECT name FROM node_view ORDER BY name")]

    def view_history(self, limit):
        """Read a bounded batch of immutable snapshots in one SQLite statement."""
        with closing(_connect(self.path)) as db:
            return db.execute(
                "SELECT name, manifest FROM node_view ORDER BY name LIMIT ?", (limit,)
            ).fetchall()

    def enable_commit_events(self):
        """Enable durable events for subsequent node mutations."""
        with closing(_connect(self.path)) as db, db:
            db.execute("INSERT OR IGNORE INTO node_commit_observer VALUES (1)")
            db.execute("DELETE FROM node_commit_rule")
            db.execute("DELETE FROM graph_commit_rule")

    def set_commit_rules(self, rules):
        """Replace observer selectors atomically without changing pending events."""
        if not isinstance(rules, list) or len(rules) > 64:
            raise ValueError("commit rules must be an array of at most 64 entries")
        selectors = sorted({_commit_selector(rule) for rule in rules})
        with closing(_connect(self.path)) as db, db:
            db.execute("DELETE FROM node_commit_observer")
            db.execute("DELETE FROM node_commit_rule")
            db.execute("DELETE FROM graph_commit_rule")
            db.executemany("INSERT INTO graph_commit_rule VALUES (?, ?)", selectors)

    def commit_events(self):
        """Read a batch of pending effects in transaction order."""
        with closing(_connect(self.path)) as db:
            return db.execute(
                """SELECT sequence, operation, kind, generation, source, target
                   FROM node_commit_event ORDER BY sequence LIMIT 256"""
            ).fetchall()

    def acknowledge_event(self, sequence):
        """Remove one handled event without affecting receipts or sequence reuse."""
        if sequence < 1:
            raise ValueError("event sequence must be positive")
        with closing(_connect(self.path)) as db, db:
            db.execute("DELETE FROM node_commit_event WHERE sequence = ?", (sequence,))

    def fork(self, destination):
        """Freeze a parent snapshot and initialize an isolated editable branch."""
        branch = Storage(destination)
        if Path(branch.path).resolve() == Path(self.path).resolve():
            raise ValueError("branch and source must differ")
        with closing(_connect(self.path)) as source, closing(_connect(branch.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            # Receipts and retained views also identify an already-used store.
            used = db.execute(
                """SELECT 1 FROM node UNION ALL SELECT 1 FROM node_branch
                   UNION ALL SELECT 1 FROM node_receipt UNION ALL SELECT 1 FROM node_view
                   UNION ALL SELECT 1 FROM node_commit_observer
                   UNION ALL SELECT 1 FROM node_commit_rule
                   UNION ALL SELECT 1 FROM graph_commit_rule
                   UNION ALL SELECT 1 FROM graph_directory LIMIT 1"""
            ).fetchone()
            if used:
                raise ValueError("branch destination must be an unused store")
            source.execute("BEGIN")
            rows = source.execute("SELECT name, contents FROM node_visible")
            db.execute("INSERT INTO node_branch VALUES (?)", (str(Path(self.path).resolve()),))
            db.execute("INSERT INTO node_sparse_branch VALUES (1)")
            db.executemany("INSERT INTO node_branch_base VALUES (?, ?)", rows)
            db.executemany("INSERT INTO graph_directory VALUES (?)",
                           source.execute("SELECT path FROM graph_directory"))
            db.execute("INSERT INTO graph_directory_baseline VALUES (1)")
            db.execute("INSERT INTO graph_directory_base SELECT path FROM graph_directory")

    def merge(self, branch_path):
        """Merge disjoint branch changes atomically and reject conflicting names."""
        if not Path(branch_path).is_file():
            raise ValueError("branch database not found")
        with closing(_connect(branch_path)) as branch, closing(_connect(self.path)) as db, db:
            branch.execute("BEGIN")
            source = branch.execute("SELECT source FROM node_branch").fetchone()
            if source != (str(Path(self.path).resolve()),):
                raise ValueError("branch belongs to a different source")
            base = dict(branch.execute("SELECT name, contents FROM node_branch_base"))
            has_projection = branch.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'view' AND name = 'node_visible'"
            ).fetchone()
            query = "SELECT name, contents FROM node_visible" if has_projection else (
                "SELECT name, contents FROM node"
            )
            edited = dict(branch.execute(query))
            base, edited = _branch_trees(branch, base, edited)
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            current = _tree_entries(*_read_tree(db))
            return _apply_tree(db, current, _merge_tree(base, current, edited))

    def restore(self, name, retain_as):
        """Restore one native snapshot and retain the prior head atomically."""
        validate_name(retain_as)
        desired = _decode_native_view(self.saved_view(name))
        with closing(_connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            _insert_view(db, retain_as, _encode_tree_snapshot(db))
            return _apply_tree(db, _tree_entries(*_read_tree(db)), desired)
