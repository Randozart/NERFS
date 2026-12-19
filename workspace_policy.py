# SPDX-License-Identifier: GPL-2.0-only
"""Load the compiled Briev workspace policy and expose its exact C ABI."""

import ctypes
import os
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p
STATE = ctypes.c_void_p


def _library_path():
    """Locate the installed or locally built workspace policy library."""
    candidates = []
    configured = os.environ.get("NERFS_WORKSPACE_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-workspace.so", here / "workspace.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")
    candidates.append(Path(build_dir) / "workspace.so")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "workspace policy library not found; run `make workspace-lib` or set "
        "NERFS_WORKSPACE_LIB"
    )


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))
_lib.__briev_init_state.argtypes = []
_lib.__briev_init_state.restype = STATE
_state = _lib.__briev_init_state()


def _signature(name, arguments, result):
    """Bind one Briev export with an explicit C ABI."""
    function = getattr(_lib, name)
    function.argtypes = arguments
    function.restype = result
    return function


def _state_signature(name, arguments, result):
    """Bind one stateful export whose first C argument is the Briev state."""
    return _signature(name, [STATE, *arguments], result)


_ws_reset = _state_signature("nerfs_ws_reset", [], I64)
_ws_phase = _state_signature("nerfs_ws_phase", [], I64)
_ws_request = _state_signature("nerfs_ws_request", [], I64)
_ws_owner = _state_signature("nerfs_ws_owner", [], I64)
_ws_approver = _state_signature("nerfs_ws_approver", [], I64)
_ws_expected = _state_signature("nerfs_ws_expected", [], I64)
_ws_deadline = _state_signature("nerfs_ws_deadline", [], I64)
_ws_inspect_deadline = _state_signature("nerfs_ws_inspect_deadline", [], I64)
_ws_serial = _state_signature("nerfs_ws_serial", [], I64)
_ws_operation = _state_signature("nerfs_ws_operation", [], ctypes.c_void_p)
_ws_payload = _state_signature("nerfs_ws_payload", [], ctypes.c_void_p)
_ws_observe = _state_signature("nerfs_ws_observe", [I64, I64, I64], I64)
_ws_propose = _state_signature("nerfs_ws_propose", [I64, I64, CSTR, I64, CSTR], I64)
_ws_status = _state_signature("nerfs_ws_status", [I64, I64, I64, I64, I64], I64)
_ws_approve = _state_signature("nerfs_ws_approve", [I64, I64, I64, I64], I64)
_ws_revoke = _state_signature("nerfs_ws_revoke", [I64, I64], I64)
_ws_disconnect = _state_signature("nerfs_ws_disconnect", [I64], I64)
_ws_commit_begin = _state_signature("nerfs_ws_commit_begin", [I64, I64, I64, I64, I64], I64)
_ws_commit_check = _state_signature("nerfs_ws_commit_check", [I64, I64, I64], I64)
_ws_commit_end = _state_signature("nerfs_ws_commit_end", [], I64)
_ws_lease_after = _signature("nerfs_ws_lease_after", [I64], I64)
_ws_live = _signature("nerfs_ws_live", [I64, I64], I64)
_record_max_bytes = _signature("nerfs_record_max_bytes", [], I64)
_record_validate = _signature("nerfs_record_validate", [CSTR, I64, CSTR], I64)
_record_next = _signature("nerfs_record_next", [I64], I64)
_record_decide = _signature(
    "nerfs_record_decide", [I64, CSTR, I64, I64, CSTR], I64
)


def _text(pointer):
    """Copy one NUL-terminated Briev-owned hex string into Python bytes."""
    return ctypes.string_at(pointer) if pointer else b""


def encode_operation(operation):
    """Encode a Python operation ID losslessly as lowercase UTF-8 hex."""
    return operation.encode("utf-8").hex().encode("ascii")


def decode_operation(hex_bytes):
    """Decode Briev's UTF-8 hex operation representation."""
    return bytes.fromhex(hex_bytes.decode("ascii")).decode("utf-8")


def encode_payload(contents):
    """Encode raw bytes losslessly as lowercase hex."""
    return contents.hex().encode("ascii")


def decode_payload(hex_bytes):
    """Decode Briev's exact lowercase hex payload representation."""
    return bytes.fromhex(hex_bytes.decode("ascii"))


def ws_reset():
    """Start a fresh broker authority state."""
    return _ws_reset(_state)


def ws_phase():
    """Read the Briev-owned broker phase."""
    return _ws_phase(_state)


def ws_request():
    """Read the held request number, or zero."""
    return _ws_request(_state)


def ws_owner():
    """Read the bound submitting connection id, or zero."""
    return _ws_owner(_state)


def ws_approver():
    """Read the bound approving connection id, or zero."""
    return _ws_approver(_state)


def ws_expected():
    """Read the held expected generation."""
    return _ws_expected(_state)


def ws_deadline():
    """Read the current pending or lease deadline."""
    return _ws_deadline(_state)


def ws_inspect_deadline():
    """Read the operator-visible lease deadline, zero before approval."""
    return _ws_inspect_deadline(_state)


def ws_serial():
    """Read the per-broker request sequence."""
    return _ws_serial(_state)


def ws_operation():
    """Read the Briev-owned UTF-8 hex operation ID."""
    return _text(_ws_operation(_state))


def ws_payload():
    """Read the Briev-owned hex payload."""
    return _text(_ws_payload(_state))


def ws_observe(now, owner_open, approver_open):
    """Apply expiry and connection-liveness facts to the authority state."""
    return _ws_observe(_state, now, owner_open, approver_open)


def ws_propose(now, owner, operation_hex, expected, payload_hex):
    """Submit one validated proposal; returns a request number or negative."""
    return _ws_propose(_state, now, owner, operation_hex, expected, payload_hex)


def ws_status(owner, request, now, owner_open, approver_open):
    """Return 1 approved, 0 pending, or -1 unavailable."""
    return _ws_status(_state, owner, request, now, owner_open, approver_open)


def ws_approve(operator, request, now, owner_open):
    """Bind an operator connection and start the lease; returns deadline or negative."""
    return _ws_approve(_state, operator, request, now, owner_open)


def ws_revoke(request, now):
    """Withdraw a matching request; returns one when state was cleared."""
    return _ws_revoke(_state, request, now)


def ws_disconnect(connection):
    """Withdraw authority bound to a closed connection id."""
    return _ws_disconnect(_state, connection)


def ws_commit_begin(owner, request, now, owner_open, approver_open):
    """Arm a one-shot commit; returns one when admitted."""
    return _ws_commit_begin(_state, owner, request, now, owner_open, approver_open)


def ws_commit_check(now, owner_open, approver_open):
    """Recheck armed authority during the storage write transaction."""
    return _ws_commit_check(_state, now, owner_open, approver_open)


def ws_commit_end():
    """Clear an armed commit after storage succeeds or rolls back."""
    return _ws_commit_end(_state)


def lease_after(now):
    """Return the Briev-owned lease deadline for an approval time."""
    return _ws_lease_after(now)


def live(now, deadline):
    """Return one while a local approval lease is live."""
    return _ws_live(now, deadline)


def record_max_bytes():
    """Return the Briev-owned synthetic record byte ceiling."""
    return _record_max_bytes()


def record_validate(operation_hex, expected, payload_hex):
    """Return one when the Briev record request contract accepts the request."""
    return _record_validate(operation_hex, expected, payload_hex)


def record_next(expected):
    """Return the next generation or negative for an invalid expected value."""
    return _record_next(expected)


def record_decide(expected, payload_hex, current_generation,
                  receipt_generation, receipt_payload_hex):
    """Return 0 apply, 1 exact replay, -1 conflict, -2 reused ID or -3 invalid.

    A negative receipt generation reports that no durable receipt exists.
    """
    return _record_decide(expected, payload_hex, current_generation,
                          receipt_generation, receipt_payload_hex)
