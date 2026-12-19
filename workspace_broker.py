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
from dataclasses import dataclass
from pathlib import Path

import workspace_policy as policy
import workspace_nodes_rpc as nodes_rpc
import workspace_scope as scope
from workspace_nodes import GenerationConflict as NodeGenerationConflict
from workspace_nodes import Storage
from workspace_record import (
    GenerationConflict,
    committed_generation,
    initialize,
    replace,
    snapshot,
)

PACKET_LIMIT = 16384
DISCONNECTED = select.POLLRDHUP | select.POLLHUP | select.POLLERR
ERROR_REASONS = {
    "denied": "unapproved",
    "conflict": "conflict",
    "invalid": "invalid",
    "not_found": "invalid",
    "storage outcome unavailable": "lost",
}


@dataclass(frozen=True)
class ScopeConfig:
    """Launcher-assigned workspace identity and operation grant."""

    workspace: str
    operation: str
    ttl_ns: int
    uses: int = 1
    prefix: bool = False
    deadline_ns: int | None = None


def now_ns():
    """Use a clock that includes system suspend."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def stop_on_interrupt(signum, frame):
    """Ignore duplicate SIGINT while unwinding and request a clean stop."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    raise KeyboardInterrupt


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


def proposal_fields(msg):
    """Translate one JSON proposal into host facts without applying policy."""
    operation = msg["operation"]
    if not isinstance(operation, str):
        raise TypeError("expected operation ID")
    expected = msg["expected"]
    if type(expected) is not int:
        raise TypeError("expected integer generation")
    encoded = msg["contents"]
    if not isinstance(encoded, str):
        raise TypeError("expected hex contents")
    payload_hex = bytes.fromhex(encoded).hex().encode("ascii")
    return operation, policy.encode_operation(operation), expected, payload_hex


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
        """Remove one peer and return whether Briev withdrew bound authority."""
        connection_id = self.by_conn.pop(id(conn), 0)
        if not connection_id:
            return 0
        self.connections.pop(connection_id, None)
        return policy.ws_disconnect(connection_id)


class Broker:
    """Adapt Unix peers and SQLite to the compiled Briev authorization policy."""

    def __init__(self, database, scope_config=None, audit=None, origin=None):
        """Start with no pending request or grant, regardless of past receipts."""
        self.database = database
        self.nodes = Storage(database)
        self.peers = PeerRegistry()
        self.scope_config = scope_config
        self.workspace = None if scope_config is None else scope_config.workspace
        self.audit = audit
        self.origin = origin
        self.pending_node = None
        self.active_scope_operation_hex = None
        policy.ws_reset()
        scope.reset()
        if scope_config is not None:
            issue_initial_scope(self, scope_config)

    def observe(self, now):
        """Expire scope and workspace authority from current host facts."""
        if self.scope_config is not None and scope.observe(now) == 1:
            write_audit(self, "expire", "denied", now,
                        {"operation": self.scope_config.operation,
                         "reason": "expired"})
        owner_open, approver_open = self.peers.open_flags()
        policy.ws_observe(now, owner_open, approver_open)
        prune_node_proposal(self)

    def disconnect(self, conn):
        """Withdraw authority bound to a connection when its endpoint closes."""
        if self.peers.disconnect(conn) == 1:
            write_audit(self, "disconnect", "recorded", now_ns(),
                        {"reason": "disconnected"})
        prune_node_proposal(self)

    def propose(self, conn, msg, now):
        """Hold exactly one validated write for operator inspection."""
        owner = self.peers.conn_id(conn)
        if owner == 0:
            raise PermissionError("connection is not attached")
        operation, operation_hex, expected, payload_hex = proposal_fields(msg)
        if not scope_check_allowed(self, operation_hex, now):
            raise PermissionError("operation outside launcher scope")
        number = policy.ws_propose(now, owner, operation_hex, expected, payload_hex)
        if number <= 0:
            raise ValueError("another request is pending or invalid request")
        if not write_audit(self, "propose", "recorded", now,
                           {"request_id": number, "operation": operation}):
            policy.ws_revoke(number, now)
            raise PermissionError("audit unavailable")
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
        """Recheck armed workspace and scope authority from current facts."""
        now = now_ns()
        scope_operation_hex = self.active_scope_operation_hex or policy.ws_operation()
        if not scope_still_live(self, scope_operation_hex, now):
            policy.ws_commit_end()
            self.active_scope_operation_hex = None
            return False
        owner_open, approver_open = self.peers.open_flags()
        admitted = policy.ws_commit_check(now, owner_open, approver_open) == 1
        if not admitted:
            self.active_scope_operation_hex = None
        return admitted

    def commit(self, conn, msg, now):
        """Consume the exact approved request and return the durable generation."""
        owner = self.peers.conn_id(conn)
        number = msg["request"]
        operation_hex = authorize_commit(self, owner, number, now)
        operation = policy.decode_operation(operation_hex)
        contents = policy.decode_payload(policy.ws_payload())
        expected = policy.ws_expected()
        try:
            generation = replace(
                self.database, operation, expected, contents, self.commit_admit
            )
        finally:
            policy.ws_commit_end()
        if not write_audit(self, "commit", "recorded", now,
                           {"request_id": number, "operation": operation}):
            raise sqlite3.OperationalError("audit unavailable after commit")
        return {"generation": generation}

    def operator(self, conn, msg, now):
        """Display, approve or withdraw an exact proposal, or recover a receipt."""
        command = msg["command"]
        if command == "receipt":
            operation = msg["operation"]
            generation = committed_generation(self.database, operation)
            if generation is not None:
                write_audit(self, "recover", "recovered", now,
                            {"operation": operation})
            return {"generation": generation}
        if command == "node_receipt":
            result = nodes_rpc.receipt_message(self.nodes, msg)
            if result["generation"] is not None:
                write_audit(self, "recover", "recovered", now,
                            {"operation": msg["operation"]})
            return result
        if command == "inspect":
            return self.inspect()
        return self.decide(conn, command, msg["request"], now)

    def inspect(self):
        """Project the Briev-owned pending or approved request to the operator."""
        prune_node_proposal(self)
        if policy.ws_phase() == 0:
            result = {"request": None}
        else:
            proposal = pending_node_operation(self)
            if proposal is not None:
                result = dict(nodes_rpc.inspect_node_proposal(proposal))
                result["request"] = policy.ws_request()
                result["deadline_ns"] = policy.ws_inspect_deadline()
            else:
                result = {
                    "request": policy.ws_request(),
                    "operation": policy.decode_operation(policy.ws_operation()),
                    "expected": policy.ws_expected(),
                    "contents": policy.ws_payload().decode("ascii"),
                    "deadline_ns": policy.ws_inspect_deadline(),
                }
        result.update(scope_view(self.scope_config, self.origin))
        return result

    def withdraw(self, number, now):
        """Withdraw the exact pending or approved request through Briev policy."""
        operation = operation_label(self)
        if policy.ws_revoke(number, now) != 1:
            raise PermissionError("no matching request")
        prune_node_proposal(self)
        if not write_audit(self, "revoke", "allowed", now,
                           {"request_id": number, "operation": operation}):
            raise sqlite3.OperationalError("audit unavailable after revocation")
        return {}

    def approve_operator(self, conn, number, now):
        """Bind the operator connection and start the Briev-owned lease."""
        operator = self.peers.conn_id(conn)
        if operator == 0:
            raise PermissionError("approval unavailable")
        owner_open, _ = self.peers.open_flags()
        operation = operation_label(self)
        deadline = policy.ws_approve(operator, number, now, owner_open)
        if deadline <= 0:
            raise PermissionError("approval unavailable")
        if not write_audit(self, "approve", "allowed", now,
                           {"request_id": number, "operation": operation}):
            policy.ws_revoke(number, now)
            prune_node_proposal(self)
            raise PermissionError("audit unavailable")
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


def node_propose(broker, conn, msg, now):
    """Hold one validated multi-node mutation for operator inspection."""
    owner = broker.peers.conn_id(conn)
    if owner == 0:
        raise PermissionError("connection is not attached")
    proposal = nodes_rpc.parse_node_proposal(msg)
    scope_operation_hex = scope.encode_identifier(proposal.operation)
    if not scope_check_allowed(broker, scope_operation_hex, now):
        raise PermissionError("operation outside launcher scope")
    binding_hex = scope.encode_identifier(proposal.binding)
    payload_hex = nodes_rpc.payload_bytes(proposal).hex().encode("ascii")
    number = policy.ws_propose(
        now, owner, binding_hex, proposal.expected, payload_hex
    )
    if number <= 0:
        raise ValueError("another request is pending or invalid request")
    broker.pending_node = (number, proposal)
    if not write_audit(broker, "propose", "recorded", now,
                       {"request_id": number, "operation": proposal.operation}):
        policy.ws_revoke(number, now)
        broker.pending_node = None
        raise PermissionError("audit unavailable")
    return {"request": number}


def node_commit(broker, conn, msg, now):
    """Consume one approved node proposal and return its durable generation."""
    owner = broker.peers.conn_id(conn)
    number = msg["request"]
    if type(number) is not int:
        raise PermissionError("no matching request")
    proposal = pending_node_operation(broker)
    if proposal is None or number != policy.ws_request():
        raise PermissionError("no matching request")
    scope_operation_hex = scope.encode_identifier(proposal.operation)
    binding_hex = authorize_commit(
        broker, owner, number, now, scope_operation_hex=scope_operation_hex
    )
    expected_binding = scope.encode_identifier(proposal.binding)
    if binding_hex != expected_binding:
        policy.ws_commit_end()
        broker.active_scope_operation_hex = None
        raise PermissionError("request binding changed")
    try:
        generation = nodes_rpc.apply_node_proposal(
            broker.nodes, proposal, admit=broker.commit_admit
        )
    finally:
        policy.ws_commit_end()
        broker.active_scope_operation_hex = None
    broker.pending_node = None
    if not write_audit(broker, "commit", "recorded", now,
                       {"request_id": number, "operation": proposal.operation}):
        raise sqlite3.OperationalError("audit unavailable after commit")
    return {"generation": generation}


def pending_node_operation(broker):
    """Return the node proposal bound to the active Briev request, if any."""
    if broker.pending_node is None or policy.ws_phase() == 0:
        return None
    number, proposal = broker.pending_node
    return proposal if number == policy.ws_request() else None


def prune_node_proposal(broker):
    """Discard node metadata when no matching Briev request remains active."""
    if broker.pending_node is None:
        return
    number, _ = broker.pending_node
    if policy.ws_phase() == 0 or policy.ws_request() != number:
        broker.pending_node = None


def operation_label(broker):
    """Report the logical operation for audits and inspection."""
    proposal = pending_node_operation(broker)
    if proposal is not None:
        return proposal.operation
    return policy.decode_operation(policy.ws_operation())


def scope_config_ttl_ns(config, issued):
    """Return the remaining deadline or the configured relative scope TTL."""
    if config.deadline_ns is None:
        return config.ttl_ns
    if config.deadline_ns <= issued:
        raise ValueError("launcher scope expired")
    return config.deadline_ns - issued


def issue_initial_scope(broker, config):
    """Issue and audit one launcher scope before any client request is read."""
    issued = now_ns()
    ttl_ns = scope_config_ttl_ns(config, issued)
    deadline = scope.issue(
        config.workspace, config.operation, issued, ttl_ns,
        scope.ScopeOptions(config.uses, int(config.prefix)),
    )
    if deadline <= 0:
        raise ValueError("invalid launcher scope")
    if config.deadline_ns is not None and deadline != config.deadline_ns:
        raise ValueError("launcher scope deadline mismatch")
    if not write_audit(broker, "grant", "allowed", issued,
                       {"operation": config.operation}):
        raise PermissionError("audit unavailable")


def write_audit(broker, event, decision, now, fields=None):
    """Record one audit event; return False when a configured sink fails."""
    if broker.audit is None:
        return True
    record = {"timestamp_ns": now, "event": event, "decision": decision}
    if broker.workspace is not None:
        record["workspace_id"] = broker.workspace
    if broker.origin is not None:
        record["session_id"] = broker.origin["session_id"]
        record["launcher_id"] = broker.origin["launcher_id"]
    if fields is not None:
        record.update(fields)
    if "request_id" in record and record["request_id"] is not None:
        record["request_id"] = str(record["request_id"])
    try:
        broker.audit.append(record)
        return True
    except (OSError, TypeError, ValueError):
        return False


def scope_view(config, origin=None):
    """Project launcher scope and verified origin facts for inspection."""
    if config is None:
        return {}
    result = {
        "workspace": config.workspace,
        "scope_operation": config.operation,
        "scope_prefix": bool(config.prefix),
        "scope_active": bool(scope.active()),
        "scope_remaining": scope.remaining(),
        "scope_deadline_ns": scope.deadline(),
    }
    if origin is not None:
        result.update({
            "origin_verified": True,
            "origin_session_id": origin["session_id"],
            "origin_session_nonce": origin["session_nonce"],
            "origin_launcher_id": origin["launcher_id"],
            "origin_client_uid": origin["client_uid"],
            "origin_deadline_ns": origin["deadline_ns"],
        })
    return result


def audit_error(broker, msg, error, now):
    """Record a denied/failed request without exposing payload contents."""
    if broker.audit is None:
        return
    request_id = msg.get("request") if isinstance(msg, dict) else None
    operation = msg.get("operation") if isinstance(msg, dict) else None
    if type(request_id) is not int:
        request_id = None
    if not isinstance(operation, str):
        operation = None
    fields = {"reason": ERROR_REASONS.get(error, "invalid")}
    if request_id is not None:
        fields["request_id"] = request_id
    if operation is not None:
        fields["operation"] = operation
    write_audit(broker, "deny", "denied", now, fields)


def scope_options_present(args):
    """Report whether the caller supplied non-default scope tuning flags."""
    return bool(args.scope_prefix or args.scope_uses != 1 or args.scope_ttl != 60)


def scope_ttl_ns(seconds):
    """Translate a bounded CLI TTL in seconds into a signed 64-bit duration."""
    if seconds <= 0 or seconds > (2**63 - 1) // 1_000_000_000:
        raise ValueError("scope ttl out of range")
    return seconds * 1_000_000_000


def scope_config_from_args(args):
    """Build one launcher scope from operator-supplied CLI options."""
    if args.workspace is None and args.allow_operation is None:
        if scope_options_present(args):
            raise ValueError("scope options require --workspace and --allow-operation")
        return None
    if args.workspace is None or args.allow_operation is None:
        raise ValueError("--workspace and --allow-operation are required together")
    return ScopeConfig(
        args.workspace, args.allow_operation, scope_ttl_ns(args.scope_ttl),
        args.scope_uses, args.scope_prefix,
    )


def require_origin_bundle(args):
    """Require the complete signed-origin option bundle."""
    bundle = (
        getattr(args, "origin_grant", None),
        getattr(args, "origin_public_key", None),
        getattr(args, "session_nonce", None),
    )
    if any(value is None for value in bundle):
        raise ValueError("origin grant, public key and session nonce are required together")


def reject_legacy_origin_flags(args):
    """Reject mixed legacy scope flags when a signed grant supplies authority."""
    legacy = (
        getattr(args, "workspace", None) is not None
        or getattr(args, "allow_operation", None) is not None
        or getattr(args, "scope_prefix", False)
        or getattr(args, "scope_uses", 1) != 1
        or getattr(args, "scope_ttl", 60) != 60
    )
    if legacy:
        raise ValueError("signed origin grants derive scope; omit legacy scope flags")


def verified_origin_grant(args, now):
    """Load and verify one signed origin grant against expected host facts."""
    from workspace_origin import load_signed_grant, verify_grant

    record = load_signed_grant(args.origin_grant)
    return verify_grant(
        record, args.origin_public_key, now_ns=now,
        expected_nonce=args.session_nonce,
        expected_client_uid=args.client_uid,
    )


def scope_from_verified_grant(grant, now):
    """Derive an exact deadline-bound broker scope from a verified grant."""
    return ScopeConfig(
        grant.workspace, grant.operation, grant.deadline_ns - now,
        uses=grant.uses, prefix=grant.prefix, deadline_ns=grant.deadline_ns,
    )


def origin_metadata(grant):
    """Return the non-secret verified origin facts for inspection and audit."""
    return {
        "session_id": grant.session_id,
        "session_nonce": grant.session_nonce,
        "launcher_id": grant.launcher_id,
        "client_uid": grant.client_uid,
        "issued_ns": grant.issued_ns,
        "deadline_ns": grant.deadline_ns,
    }


def origin_scope_from_args(args):
    """Verify a signed origin grant and derive the exact broker scope from it."""
    require_origin_bundle(args)
    reject_legacy_origin_flags(args)
    now = now_ns()
    grant = verified_origin_grant(args, now)
    return scope_from_verified_grant(grant, now), origin_metadata(grant)


def resolve_scope(args):
    """Choose either a verified signed origin grant or the legacy CLI scope."""
    origin_flags = (
        getattr(args, "origin_grant", None) is not None
        or getattr(args, "origin_public_key", None) is not None
        or getattr(args, "session_nonce", None) is not None
    )
    if origin_flags:
        return origin_scope_from_args(args)
    return scope_config_from_args(args), None


def scope_check_allowed(broker, operation_hex, now):
    """Allow only operations admitted by the configured launcher scope."""
    if broker.scope_config is None:
        return True
    return scope.check_hex(operation_hex, now) == 1


def scope_reserve(broker, operation_hex, now):
    """Reserve one use from the configured launcher scope at commit arming."""
    if broker.scope_config is None:
        return True
    return scope.consume_hex(operation_hex, now) == 1


def scope_still_live(broker, operation_hex, now):
    """Recheck scope operation and deadline without requiring another use."""
    if broker.scope_config is None:
        return True
    return scope.check_live_hex(operation_hex, now) == 1


def authorize_commit(broker, owner, number, now, scope_operation_hex=None):
    """Consume scope and arm the one-shot Briev commit for one exact request."""
    if owner == 0 or type(number) is not int:
        raise PermissionError("no matching request")
    owner_open, approver_open = broker.peers.open_flags()
    binding_hex = policy.ws_operation()
    operation_hex = binding_hex if scope_operation_hex is None else scope_operation_hex
    if not scope_check_allowed(broker, operation_hex, now):
        raise PermissionError("operation outside launcher scope")
    if policy.ws_commit_begin(owner, number, now, owner_open, approver_open) != 1:
        raise PermissionError("request is unapproved, expired or disconnected")
    if not scope_reserve(broker, operation_hex, now):
        policy.ws_commit_end()
        raise PermissionError("launcher scope closed")
    broker.active_scope_operation_hex = operation_hex
    return binding_hex


def dispatch(broker, conn, role, packet):
    """Apply only the commands available on the authenticated endpoint."""
    msg = {}
    now = now_ns()
    try:
        if len(packet) > PACKET_LIMIT:
            raise ValueError("request too large")
        msg = json.loads(packet)
        broker.observe(now)
        if role == "operator":
            result = broker.operator(conn, msg, now)
        else:
            result = client_command(broker, conn, msg, now)
    except PermissionError:
        result = {"error": "denied"}
    except (GenerationConflict, NodeGenerationConflict):
        result = {"error": "conflict"}
    except (ValueError, KeyError, TypeError, RecursionError):
        result = {"error": "invalid"}
    except sqlite3.Error:
        result = {"error": "storage outcome unavailable"}
    else:
        if isinstance(result, dict) and "error" in result:
            audit_error(broker, msg, result["error"], now)
        return result
    audit_error(broker, msg, result["error"], now)
    return result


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
    if command == "node_snapshot":
        try:
            return nodes_rpc.snapshot_message(broker.nodes, msg)
        except LookupError:
            return {"error": "not_found"}
    if command == "node_list":
        return nodes_rpc.list_message(broker.nodes)
    if command == "node_propose":
        return node_propose(broker, conn, msg, now)
    if command == "node_status":
        return broker.status(conn, msg, now)
    if command == "node_commit":
        return node_commit(broker, conn, msg, now)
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


def serve(directory, client_uid, scope_config=None, audit_path=None, origin=None):
    """Run one broker under the local operator account."""
    database = state_database(directory, client_uid)
    audit = None
    if audit_path is not None:
        from workspace_audit import AuditLog
        audit = AuditLog(audit_path)
    owner = os.geteuid()
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        listener(stack, selector, directory, "operator", owner)
        listener(stack, selector, directory, "client", client_uid)
        initialize(database)
        broker = Broker(database, scope_config, audit, origin)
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
    parser.add_argument("--workspace")
    parser.add_argument("--allow-operation")
    parser.add_argument("--scope-prefix", action="store_true")
    parser.add_argument("--scope-uses", type=int, default=1)
    parser.add_argument("--scope-ttl", type=int, default=60)
    parser.add_argument("--origin-grant", type=Path)
    parser.add_argument("--origin-public-key", type=Path)
    parser.add_argument("--session-nonce")
    parser.add_argument("--audit-log", type=Path)
    args = parser.parse_args()
    signal.signal(signal.SIGINT, stop_on_interrupt)
    try:
        directory = args.directory.resolve(strict=True)
        if args.operator:
            if (args.origin_grant is not None or args.origin_public_key is not None
                    or args.session_nonce is not None):
                raise ValueError("origin grant options belong to the broker role")
            operator_console(directory)
        else:
            scope_config, origin = resolve_scope(args)
            serve(directory, args.client_uid, scope_config, args.audit_log, origin)
    except (EOFError, KeyboardInterrupt):
        # A second interrupt during interpreter shutdown must not turn a
        # clean stop into a failed process exit.
        signal.signal(signal.SIGINT, signal.SIG_IGN)


if __name__ == "__main__":
    main()
