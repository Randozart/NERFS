# SPDX-License-Identifier: GPL-2.0-only
"""Durable append-only audit sink with Briev-owned field policy."""

import ctypes
import fcntl
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p


def _library_path():
    """Locate the installed or locally built Briev audit policy library."""
    candidates = []
    configured = os.environ.get("NERFS_AUDIT_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-audit.so", here / "audit.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")
    candidates.append(Path(build_dir) / "audit.so")
    candidates.append(Path("/scratch/briev-builds/nerfs/audit.so"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "audit policy library not found; build briev/audit.bv or set NERFS_AUDIT_LIB"
    )


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))


def _signature(name, arguments, result):
    """Bind one pure Briev audit-policy export with an explicit C ABI."""
    function = getattr(_lib, name)
    function.argtypes = arguments
    function.restype = result
    return function


_audit_text_ok = _signature("nerfs_audit_text_ok", [CSTR, I64, I64], I64)
_audit_event_code = _signature("nerfs_audit_event_code", [CSTR], I64)
_audit_decision_code = _signature("nerfs_audit_decision_code", [CSTR], I64)
_audit_reason_code = _signature("nerfs_audit_reason_code", [CSTR], I64)

ALLOWED_FIELDS = frozenset(
    {
        "timestamp_ns", "event", "decision", "request_id", "workspace_id",
        "operation", "reason", "session_id", "launcher_id",
    }
)
REQUIRED_FIELDS = frozenset({"timestamp_ns", "event", "decision"})
FORBIDDEN_PARTS = (
    "content",
    "payload",
    "keystroke",
    "password",
    "secret",
    "token",
    "credential",
    "key",
)
TEXT_FIELD_LIMIT = 128


class AuditCorrupt(ValueError):
    """The audit log contains a malformed or non-canonical complete record."""


def encode_text(value):
    """Encode one Python string as lowercase UTF-8 hex for Briev."""
    if not isinstance(value, str):
        raise TypeError("audit text must be a string")
    return value.encode("utf-8").hex().encode("ascii")


def text_ok(text_hex, minimum, maximum):
    """Return one when Briev accepts a UTF-8-hex field within a codepoint range."""
    if not isinstance(text_hex, bytes):
        raise TypeError("text_hex must be bytes")
    return _audit_text_ok(text_hex, minimum, maximum) == 1


def event_code(name):
    """Return the Briev event code or raise for an unknown event name."""
    code = _audit_event_code(encode_text(name))
    if code == 0:
        raise ValueError(f"unknown audit event: {name!r}")
    return code


def decision_code(name):
    """Return the Briev decision code or raise for an unknown decision name."""
    code = _audit_decision_code(encode_text(name))
    if code == 0:
        raise ValueError(f"unknown audit decision: {name!r}")
    return code


def reason_code(name):
    """Return the Briev reason code or raise for an unknown reason name."""
    code = _audit_reason_code(encode_text(name))
    if code == 0:
        raise ValueError(f"unknown audit reason: {name!r}")
    return code


def _validate_field_name(field):
    """Validate one field name and reject sensitive or unknown names explicitly."""
    if not isinstance(field, str):
        raise TypeError("audit field names must be strings")
    if field in ALLOWED_FIELDS:
        return
    lowered = field.lower()
    if any(part in lowered for part in FORBIDDEN_PARTS):
        raise ValueError(f"sensitive audit field not permitted: {field}")
    raise ValueError(f"unknown audit field: {field}")


def validate_field_names(fields):
    """Accept only documented audit fields and refuse sensitive names."""
    if not isinstance(fields, Mapping):
        raise TypeError("audit record must be a mapping")
    for field in fields:
        _validate_field_name(field)


def _validate_text_field(record, field):
    """Validate one optional bounded UTF-8 text field through Briev."""
    if field not in record:
        return
    value = record[field]
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if _audit_text_ok(encode_text(value), 1, TEXT_FIELD_LIMIT) != 1:
        raise ValueError(f"invalid audit field {field}: expected 1..128 Unicode code points")


def validate_record(record):
    """Require the exact documented audit schema and Briev-approved values."""
    validate_field_names(record)
    missing = REQUIRED_FIELDS - set(record)
    if missing:
        raise ValueError(f"missing required audit fields: {sorted(missing)}")
    timestamp = record["timestamp_ns"]
    if type(timestamp) is not int or timestamp < 0 or timestamp >= 2**63:
        raise ValueError("timestamp_ns must be a non-negative signed 64-bit integer")
    event_code(record["event"])
    decision_code(record["decision"])
    for field in (
        "request_id", "workspace_id", "operation", "session_id", "launcher_id"
    ):
        _validate_text_field(record, field)
    if "reason" in record:
        reason_code(record["reason"])


def canonical_record(record):
    """Validate and normalize one record to documented, non-null fields."""
    validate_field_names(record)
    normalized = {}
    for field in ALLOWED_FIELDS:
        if field not in record or record[field] is None:
            continue
        normalized[field] = record[field]
    validate_record(normalized)
    return normalized


def encode_record(record):
    """Serialize one validated record as canonical ASCII JSON plus newline."""
    normalized = canonical_record(record)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii") + b"\n"


def checked_audit_file(info):
    """Require an owner-only 0600 regular file before reading or appending."""
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise PermissionError("audit log must be an owner-only mode 0600 regular file")


def _reject_json_constant(value):
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise ValueError(f"invalid JSON constant: {value}")


def _decode_line(raw, line_number):
    """Decode and strictly validate one complete canonical audit record."""
    try:
        text = raw.decode("utf-8")
        record = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise AuditCorrupt(f"malformed audit JSON at line {line_number}") from error
    if not isinstance(record, dict):
        raise AuditCorrupt(f"audit record at line {line_number} is not an object")
    try:
        normalized = canonical_record(record)
    except (TypeError, ValueError) as error:
        raise AuditCorrupt(f"invalid audit record at line {line_number}: {error}") from error
    canonical = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    if canonical != raw:
        raise AuditCorrupt(f"non-canonical audit record at line {line_number}")
    return normalized


def _read_audit_bytes(path):
    """Read the current audit bytes, treating an absent log as empty."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def split_complete_tail(data):
    """Split bytes into complete lines and an unterminated trailing fragment."""
    if not data:
        return b"", 0
    if data.endswith(b"\n"):
        return data, 0
    boundary = data.rfind(b"\n")
    if boundary < 0:
        return b"", len(data)
    return data[: boundary + 1], len(data) - boundary - 1


def decode_complete_lines(complete):
    """Strictly decode every complete newline-terminated audit record."""
    if not complete:
        return []
    records = []
    for number, raw in enumerate(complete.split(b"\n")[:-1], start=1):
        if not raw:
            raise AuditCorrupt(f"empty audit record at line {number}")
        records.append(_decode_line(raw, number))
    return records


class AuditLog:
    """Append canonical JSON Lines records with owner-only, fsynced durability."""

    def __init__(self, path):
        """Bind the sink to one caller-selected audit file path."""
        self.path = Path(path)

    def sync_parent(self):
        """Persist the directory entry after appending to an existing/new file."""
        descriptor = os.open(
            self.path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def append(self, record):
        """Validate, write and fsync one complete canonical audit line."""
        encoded = encode_record(record)
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(self.path, flags, 0o600)
        try:
            checked_audit_file(os.fstat(descriptor))
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                info = os.fstat(descriptor)
                checked_audit_file(info)
                if info.st_size and os.pread(descriptor, 1, info.st_size - 1) != b"\n":
                    raise AuditCorrupt(
                        "incomplete trailing audit record; call truncate_incomplete_tail()"
                    )
                view = memoryview(encoded)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError("audit append made no progress")
                    view = view[written:]
                os.fsync(descriptor)
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
        self.sync_parent()
        return canonical_record(record)

    def truncate_incomplete_tail(self):
        """Explicitly discard an incomplete trailing line and return its length."""
        try:
            descriptor = os.open(
                self.path,
                os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            return 0
        try:
            checked_audit_file(os.fstat(descriptor))
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                size = os.fstat(descriptor).st_size
                if size == 0 or os.pread(descriptor, 1, size - 1) == b"\n":
                    return 0
                position = size
                while position > 0:
                    start = max(0, position - 4096)
                    chunk = os.pread(descriptor, position - start, start)
                    found = chunk.rfind(b"\n")
                    if found >= 0:
                        keep = start + found + 1
                        os.ftruncate(descriptor, keep)
                        os.fsync(descriptor)
                        return size - keep
                    position = start
                os.ftruncate(descriptor, 0)
                os.fsync(descriptor)
                return size
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def read_complete_records(self):
        """Return (records, trailing_bytes) without hiding a partial final line."""
        complete, trailing = split_complete_tail(_read_audit_bytes(self.path))
        return decode_complete_lines(complete), trailing

    def read_records(self):
        """Return all records, raising when a crash left an incomplete tail."""
        records, trailing = self.read_complete_records()
        if trailing:
            raise AuditCorrupt(f"incomplete trailing audit record ({trailing} bytes)")
        return records
