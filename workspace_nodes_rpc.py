# SPDX-License-Identifier: GPL-2.0-only
"""Strict JSON protocol adapter for multi-node broker storage."""

import hashlib
from dataclasses import dataclass

import workspace_nodes

KIND_BY_NAME = {
    "create": workspace_nodes.CREATE,
    "replace": workspace_nodes.REPLACE,
    "append": workspace_nodes.APPEND,
    "truncate": workspace_nodes.TRUNCATE,
    "rename": workspace_nodes.RENAME,
    "delete": workspace_nodes.DELETE,
}
NAME_BY_KIND = {value: key for key, value in KIND_BY_NAME.items()}
_PAYLOAD_KINDS = frozenset({"create", "replace", "append"})
_BASE_FIELDS = frozenset({"command", "kind", "operation", "source", "expected"})
_KIND_FIELDS = {
    "create": frozenset({"contents"}),
    "replace": frozenset({"contents"}),
    "append": frozenset({"contents"}),
    "truncate": frozenset({"length"}),
    "rename": frozenset({"target"}),
    "delete": frozenset(),
}
_MAX_HEX_LENGTH = 2 * workspace_nodes.MAX_NODE_BYTES


@dataclass(frozen=True)
class NodeProposal:
    """One validated proposal bound to an exact Briev canonical request key."""

    operation: str
    kind: int
    kind_name: str
    source: str
    target: str
    expected: int
    length: int
    contents: bytes
    request_key: bytes
    binding: str


def _binding_from_key(request_key):
    """Derive the 69-character workspace-policy binding from a canonical key."""
    if not isinstance(request_key, bytes) or not request_key:
        raise TypeError("request_key must be nonempty bytes")
    return "node:" + hashlib.sha256(request_key).hexdigest()


def _required_string(msg, field):
    """Require a concrete string field in one JSON object."""
    if field not in msg:
        raise ValueError(f"missing field {field}")
    value = msg[field]
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    return value


def _required_int(msg, field):
    """Require an exact integer field, rejecting booleans and coercions."""
    if field not in msg:
        raise ValueError(f"missing field {field}")
    value = msg[field]
    if type(value) is not int:
        raise TypeError(f"{field} must be an integer")
    return value


def _required_hex(msg, field):
    """Decode one strictly lowercase even-length hex payload."""
    encoded = _required_string(msg, field)
    if len(encoded) % 2 or len(encoded) > _MAX_HEX_LENGTH:
        raise ValueError(f"{field} is not a bounded lowercase hex payload")
    try:
        contents = bytes.fromhex(encoded)
    except ValueError as error:
        raise ValueError(f"{field} is not lowercase hex") from error
    if contents.hex() != encoded:
        raise ValueError(f"{field} is not canonical lowercase hex")
    return contents


def _validate_fields(msg, kind_name):
    """Reject non-objects, unknown fields, missing fields and wrong commands."""
    if not isinstance(msg, dict):
        raise TypeError("node proposal must be an object")
    allowed = _BASE_FIELDS | _KIND_FIELDS[kind_name]
    unknown = set(msg) - allowed
    if unknown:
        raise ValueError(f"unknown node proposal fields: {sorted(unknown)}")
    required = allowed - {"command"}
    missing = required - set(msg)
    if missing:
        raise ValueError(f"missing node proposal fields: {sorted(missing)}")
    if "command" in msg and msg["command"] != "node_propose":
        raise ValueError("unexpected command")


def _proposal_request(kind_name, msg):
    """Translate validated JSON fields into one Briev-normalized storage request."""
    kind = KIND_BY_NAME[kind_name]
    operation = _required_string(msg, "operation")
    source = _required_string(msg, "source")
    expected = _required_int(msg, "expected")
    target = None
    length = 0
    contents = None
    if kind_name in _PAYLOAD_KINDS:
        contents = _required_hex(msg, "contents")
    elif kind_name == "truncate":
        length = _required_int(msg, "length")
    elif kind_name == "rename":
        target = _required_string(msg, "target")
    request = workspace_nodes.NodeRequest(
        source, target=target, expected=expected, length=length, contents=contents
    )
    request_key = workspace_nodes.canonical_key(kind, operation, request)
    return kind, target or "", contents or b"", request_key


def parse_node_proposal(msg):
    """Validate one client JSON node proposal through Briev node policy."""
    if not isinstance(msg, dict):
        raise TypeError("node proposal must be an object")
    kind_name = msg.get("kind")
    if not isinstance(kind_name, str) or kind_name not in KIND_BY_NAME:
        raise ValueError("invalid node operation kind")
    _validate_fields(msg, kind_name)
    kind, target, contents, request_key = _proposal_request(kind_name, msg)
    return NodeProposal(
        operation=msg["operation"],
        kind=kind,
        kind_name=kind_name,
        source=msg["source"],
        target=target,
        expected=msg["expected"],
        length=msg.get("length", 0) if kind_name == "truncate" else 0,
        contents=contents,
        request_key=request_key,
        binding=_binding_from_key(request_key),
    )


def binding_for(proposal):
    """Recompute the workspace-policy binding for one parsed node proposal."""
    if not isinstance(proposal, NodeProposal):
        raise TypeError("proposal must be a NodeProposal")
    return _binding_from_key(proposal.request_key)


def payload_bytes(proposal):
    """Return only the bytes the workspace policy must separately bind."""
    if not isinstance(proposal, NodeProposal):
        raise TypeError("proposal must be a NodeProposal")
    return proposal.contents if proposal.kind_name in _PAYLOAD_KINDS else b""


def _storage_request(proposal):
    """Rebuild the normalized NodeRequest carried by one parsed proposal."""
    target = proposal.target if proposal.kind_name == "rename" else None
    contents = (
        proposal.contents if proposal.kind_name in _PAYLOAD_KINDS else None
    )
    length = proposal.length if proposal.kind_name == "truncate" else 0
    return workspace_nodes.NodeRequest(
        proposal.source,
        target=target,
        expected=proposal.expected,
        length=length,
        contents=contents,
    )


def apply_node_proposal(store, proposal, admit=None):
    """Apply one parsed proposal through Storage's admission-checked transaction."""
    if not isinstance(store, workspace_nodes.Storage):
        raise TypeError("store must be a workspace_nodes.Storage")
    if not isinstance(proposal, NodeProposal):
        raise TypeError("proposal must be a NodeProposal")
    return store.apply(
        proposal.kind, proposal.operation, _storage_request(proposal), admit=admit
    )


def inspect_node_proposal(proposal):
    """Project exact operator-visible facts without exposing policy binding text."""
    if not isinstance(proposal, NodeProposal):
        raise TypeError("proposal must be a NodeProposal")
    view = {
        "operation": proposal.operation,
        "kind": proposal.kind_name,
        "source": proposal.source,
        "expected": proposal.expected,
        "length": proposal.length,
        "contents": proposal.contents.hex(),
    }
    if proposal.kind_name == "rename":
        view["target"] = proposal.target
    return view


def _validate_query(msg, command, fields):
    """Validate one strict read-only node query packet."""
    if not isinstance(msg, dict):
        raise TypeError("node query must be an object")
    allowed = {"command", *fields}
    unknown = set(msg) - allowed
    if unknown:
        raise ValueError(f"unknown node query fields: {sorted(unknown)}")
    if "command" in msg and msg["command"] != command:
        raise ValueError("unexpected command")
    missing = set(fields) - set(msg)
    if missing:
        raise ValueError(f"missing node query fields: {sorted(missing)}")


def snapshot_message(store, msg):
    """Serve one exact node snapshot or raise LookupError when it is absent."""
    _validate_query(msg, "node_snapshot", ("name",))
    name = _required_string(msg, "name")
    row = store.snapshot(name)
    if row is None:
        raise LookupError("node not found")
    return {"generation": row[0], "contents": row[1].hex()}


def list_message(store):
    """Project the current nodes as bounded JSON summaries."""
    return {
        "nodes": [
            {"name": name, "generation": generation, "length": length}
            for name, generation, length in store.list_nodes()
        ]
    }


def receipt_message(store, msg):
    """Resolve one durable node receipt without repeating its mutation."""
    _validate_query(msg, "node_receipt", ("operation",))
    operation = _required_string(msg, "operation")
    return {"generation": store.receipt(operation)}
