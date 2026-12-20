# SPDX-License-Identifier: GPL-2.0-only
"""Bind the compiled Briev read-authorization policy to Python callers."""

import ctypes
import os
from pathlib import Path

I64 = ctypes.c_int64
STATE = ctypes.c_void_p

RESOURCE_RECORD = 1
RESOURCE_NODE = 2
OP_SNAPSHOT = 1
OP_LIST = 2
OP_READ = 3


def _library_path():
    """Locate the compiled Briev access policy in configured or installed paths."""
    candidates = []
    configured = os.environ.get("NERFS_ACCESS_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-access.so", here / "access.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")
    candidates.append(Path(build_dir) / "access.so")
    candidates.append(Path("/scratch/briev-builds/nerfs/access.so"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "access policy library not found; build access.so or set NERFS_ACCESS_LIB"
    )


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))
_init = getattr(_lib, "__briev_init_state", None)
if _init is not None:
    _init.argtypes = []
    _init.restype = STATE
    _state = _init()
else:
    _state = None


def _signature(name, arguments, result):
    """Bind one Briev access-policy export with its exact C ABI."""
    function = getattr(_lib, name)
    function.argtypes = arguments
    function.restype = result
    return function


_read_ok = _signature("nerfs_access_read_ok", [I64] * 6, I64)


def _require_int(value, label):
    """Require one concrete 64-bit integer and reject booleans."""
    if type(value) is not int or value < -(1 << 63) or value > (1 << 63) - 1:
        raise TypeError(f"{label} must be a signed 64-bit integer")
    return value


def read_ok(scope_present, scope_active, now_ns, deadline_ns, pair):
    """Return True only for a live scope and one valid (resource, operation) pair."""
    if type(pair) is not tuple or len(pair) != 2:
        raise TypeError("pair must be a (resource, operation) tuple")
    resource_code, operation_code = pair
    values = (
        _require_int(scope_present, "scope_present"),
        _require_int(scope_active, "scope_active"),
        _require_int(now_ns, "now_ns"),
        _require_int(deadline_ns, "deadline_ns"),
        _require_int(resource_code, "resource_code"),
        _require_int(operation_code, "operation_code"),
    )
    return _read_ok(*values) == 1
