# SPDX-License-Identifier: GPL-2.0-only
"""Bind the compiled Briev launcher-scope policy to Python callers."""

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p
STATE = ctypes.c_void_p


@dataclass(frozen=True)
class ScopeOptions:
    """Launcher-selected use budget and exact-versus-prefix match mode."""

    uses: int = 1
    prefix: int = 0


def _library_path():
    """Locate the compiled scope policy in configured, build, or installed paths."""
    candidates = []
    configured = os.environ.get("NERFS_SCOPE_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-scope.so", here / "scope.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs-scope")
    candidates.append(Path(build_dir) / "scope.so")
    candidates.append(Path("/scratch/briev-builds/nerfs/scope.so"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "scope policy library not found; build scope.bv or set NERFS_SCOPE_LIB"
    )


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))
_lib.__briev_init_state.argtypes = []
_lib.__briev_init_state.restype = STATE
_state = _lib.__briev_init_state()


def _signature(name, arguments, result):
    """Bind one stateful Briev scope export with its exact C ABI."""
    function = getattr(_lib, name)
    function.argtypes = [STATE, *arguments]
    function.restype = result
    return function


_scope_reset = _signature("nerfs_scope_reset", [], I64)
_scope_issue = _signature(
    "nerfs_scope_issue", [CSTR, CSTR, I64, I64, I64, I64], I64
)
_scope_check = _signature("nerfs_scope_check", [CSTR, I64], I64)
_scope_check_live = _signature("nerfs_scope_check_live", [CSTR, I64], I64)
_scope_consume = _signature("nerfs_scope_consume", [CSTR, I64], I64)
_scope_revoke = _signature("nerfs_scope_revoke", [], I64)
_scope_observe = _signature("nerfs_scope_observe", [I64], I64)
_scope_active = _signature("nerfs_scope_active", [], I64)
_scope_remaining = _signature("nerfs_scope_remaining", [], I64)
_scope_deadline = _signature("nerfs_scope_deadline", [], I64)
_scope_workspace = _signature("nerfs_scope_workspace", [], ctypes.c_void_p)
_scope_operation = _signature("nerfs_scope_operation", [], ctypes.c_void_p)
_scope_prefix_mode = _signature("nerfs_scope_prefix_mode", [], I64)


def _text(pointer):
    """Copy one NUL-terminated Briev-owned hex string into Python bytes."""
    return ctypes.string_at(pointer) if pointer else b""


def encode_identifier(value):
    """Encode a Python workspace/operation identifier as lowercase UTF-8 hex."""
    if not isinstance(value, str):
        raise TypeError("identifier must be a string")
    return value.encode("utf-8").hex().encode("ascii")


def decode_identifier(hex_bytes):
    """Decode Briev's lowercase UTF-8 hex identifier representation."""
    return bytes.fromhex(hex_bytes.decode("ascii")).decode("utf-8")


def reset():
    """Clear the current launcher scope and all remaining uses."""
    return _scope_reset(_state)


def _resolve_options(options):
    """Accept ScopeOptions or a legacy integer use count."""
    if options is None:
        return ScopeOptions()
    if isinstance(options, ScopeOptions):
        return options
    if type(options) is int:
        return ScopeOptions(uses=options)
    raise TypeError("options must be ScopeOptions or an integer use count")


def issue(workspace, operation, now, ttl_ns, options=None):
    """Issue one workspace/operation scope from Python identifiers."""
    return issue_hex(
        encode_identifier(workspace), encode_identifier(operation),
        now, ttl_ns, options,
    )


def issue_hex(workspace_hex, operation_hex, now, ttl_ns, options=None):
    """Issue one scope from already-encoded lowercase hex identifiers."""
    chosen = _resolve_options(options)
    return _scope_issue(
        _state, workspace_hex, operation_hex, now, ttl_ns,
        chosen.uses, chosen.prefix,
    )


def check(operation, now):
    """Return one when the exact operation is live and has uses left."""
    return check_hex(encode_identifier(operation), now)


def check_hex(operation_hex, now):
    """Check an already-encoded operation without consuming a use."""
    return _scope_check(_state, operation_hex, now)


def check_live(operation, now):
    """Check exact-or-prefix operation and deadline, ignoring remaining uses."""
    return check_live_hex(encode_identifier(operation), now)


def check_live_hex(operation_hex, now):
    """Check liveness after a use has been reserved for an armed commit."""
    return _scope_check_live(_state, operation_hex, now)


def consume(operation, now):
    """Consume one use for the exact live operation; return one on success."""
    return consume_hex(encode_identifier(operation), now)


def consume_hex(operation_hex, now):
    """Consume one use from an already-encoded operation identifier."""
    return _scope_consume(_state, operation_hex, now)


def revoke():
    """Withdraw the current scope; return one when anything was cleared."""
    return _scope_revoke(_state)


def observe(now):
    """Expire a scope at its deadline; return one when it was cleared."""
    return _scope_observe(_state, now)


def active():
    """Return the configured, unrevoked, unexpired flag as last observed."""
    return _scope_active(_state)


def remaining():
    """Return the remaining use count for the installed scope."""
    return _scope_remaining(_state)


def deadline():
    """Return the scope's absolute CLOCK_BOOTTIME deadline in nanoseconds."""
    return _scope_deadline(_state)


def workspace():
    """Return the installed workspace identifier, or an empty string."""
    return decode_identifier(_text(_scope_workspace(_state)))


def operation():
    """Return the installed operation identifier, or an empty string."""
    return decode_identifier(_text(_scope_operation(_state)))


def prefix_mode():
    """Return one when the installed operation scope is a prefix rule."""
    return _scope_prefix_mode(_state)
