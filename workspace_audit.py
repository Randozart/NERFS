# SPDX-License-Identifier: GPL-2.0-only
"""Durable append-only audit sink with Briev policy and a SHA-256 chain.

Each appended record carries previous_hash and record_hash. The chain detects
field edits, reordering, insertion and middle deletion; whole-tail truncation
still needs an externally retained chain head.
"""

import ctypes
import fcntl
import hashlib
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p

GENESIS_HASH = "0" * 64
HASH_FIELDS = frozenset({"previous_hash", "record_hash"})
AUDIT_TAIL_LIMIT = 1_048_576
AUDIT_LINE_LIMIT = 16_384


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
_audit_hash_ok = _signature("nerfs_audit_hash_ok", [CSTR], I64)

ALLOWED_FIELDS = frozenset(
    {
        "timestamp_ns", "event", "decision", "request_id", "workspace_id",
        "operation", "reason", "session_id", "launcher_id", "previous_hash",
        "record_hash",
    }
)
REQUIRED_FIELDS = frozenset({"timestamp_ns", "event", "decision"})
FORBIDDEN_PARTS = (
    "content", "payload", "keystroke", "password", "secret", "token",
    "credential", "key",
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


def hash_ok(value):
    """Return True when Briev accepts 64 lowercase ASCII hex chain hash digits."""
    if not isinstance(value, str):
        raise TypeError("audit hash must be a string")
    return _audit_hash_ok(encode_text(value)) == 1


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


def _validate_hash_field(record, field):
    """Validate one optional chain hash through Briev's hex policy."""
    if field not in record:
        return
    value = record[field]
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if not hash_ok(value):
        raise ValueError(f"invalid audit field {field}: expected 64 lowercase hex digits")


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
    for field in HASH_FIELDS:
        _validate_hash_field(record, field)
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


def _canonical_bytes(record):
    """Serialize a normalized record as canonical ASCII JSON without newline."""
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def encode_record(record):
    """Serialize one validated record as canonical ASCII JSON plus newline."""
    return _canonical_bytes(canonical_record(record)) + b"\n"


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


def _strict_object(pairs):
    """Reject duplicate keys while decoding one canonical audit line."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _decode_line(raw, line_number):
    """Decode and strictly validate one complete canonical audit record."""
    try:
        text = raw.decode("utf-8")
        record = json.loads(
            text, parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise AuditCorrupt(f"malformed audit JSON at line {line_number}") from error
    if not isinstance(record, dict):
        raise AuditCorrupt(f"audit record at line {line_number} is not an object")
    try:
        normalized = canonical_record(record)
    except (TypeError, ValueError) as error:
        raise AuditCorrupt(f"invalid audit record at line {line_number}: {error}") from error
    if _canonical_bytes(normalized) != raw:
        raise AuditCorrupt(f"non-canonical audit record at line {line_number}")
    return normalized


def _record_hash(record):
    """Compute one record hash over canonical JSON excluding record_hash."""
    body = {key: value for key, value in record.items() if key != "record_hash"}
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


def _check_record_hash(record, line_number):
    """Require both chain fields and a matching record_hash on one record."""
    if not HASH_FIELDS.issubset(record):
        raise AuditCorrupt(f"missing hash chain fields at line {line_number}")
    if record["record_hash"] != _record_hash(record):
        raise AuditCorrupt(f"record hash mismatch at line {line_number}")


def _chain_record(entry, previous, number):
    """Validate one canonical record and its link to the preceding hash."""
    try:
        record = canonical_record(entry)
    except (TypeError, ValueError) as error:
        raise AuditCorrupt(f"invalid audit record at line {number}: {error}") from error
    if "previous_hash" not in record:
        raise AuditCorrupt(f"missing hash chain fields at line {number}")
    if record["previous_hash"] != previous:
        raise AuditCorrupt(f"broken audit chain at line {number}")
    _check_record_hash(record, number)
    return record


def _verify_expected_head(head, expected_head):
    """Require a supplied external chain head to match the verified tail."""
    if expected_head is None:
        return
    if not isinstance(expected_head, str) or not hash_ok(expected_head):
        raise AuditCorrupt("expected audit chain head must be 64 lowercase hex digits")
    if head != expected_head:
        raise AuditCorrupt("audit chain head mismatch")


def verify_chain(records, expected_head=None):
    """Verify one complete list of records and optionally its external head."""
    if not isinstance(records, list):
        raise AuditCorrupt("audit chain must be a list of records")
    previous = GENESIS_HASH
    for number, entry in enumerate(records, start=1):
        record = _chain_record(entry, previous, number)
        previous = record["record_hash"]
    head = None if not records else previous
    _verify_expected_head(head, expected_head)
    return head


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
    """Strictly decode and verify every complete newline-terminated record."""
    if not complete:
        return []
    records = []
    for number, raw in enumerate(complete.split(b"\n")[:-1], start=1):
        if not raw:
            raise AuditCorrupt(f"empty audit record at line {number}")
        records.append(_decode_line(raw, number))
    verify_chain(records)
    return records


def _tail_parts(descriptor, chunk, start):
    """Return only complete lines whose start boundary is verified."""
    parts = chunk.split(b"\n")[:-1]
    if start > 0 and parts and os.pread(descriptor, 1, start - 1) != b"\n":
        return parts[1:]
    return parts


def _tail_complete_lines(descriptor, size, wanted=2):
    """Return (tail_lines, covers_file) under the caller's file lock."""
    if size == 0:
        return [], True
    if os.pread(descriptor, 1, size - 1) != b"\n":
        raise AuditCorrupt("incomplete trailing audit record; call truncate_incomplete_tail()")
    read_size = min(size, AUDIT_LINE_LIMIT * wanted)
    while True:
        start = size - read_size
        chunk = os.pread(descriptor, read_size, start)
        parts = _tail_parts(descriptor, chunk, start)
        if start == 0:
            return parts[-wanted:], len(parts) <= wanted
        if len(parts) >= wanted:
            return parts[-wanted:], False
        read_size = min(size, read_size * 2)
        if read_size > AUDIT_TAIL_LIMIT:
            raise AuditCorrupt("audit tail exceeds the bounded scan limit")


def _check_tail_genesis(records, covers_file):
    """Check the genesis link when the tail window includes the first record."""
    if covers_file and records[0]["previous_hash"] != GENESIS_HASH:
        raise AuditCorrupt("broken audit chain at genesis")


def _check_tail_link(records, covers_file):
    """Check the adjacent link or require the preceding record to be present."""
    if len(records) == 2:
        if records[1]["previous_hash"] != records[0]["record_hash"]:
            raise AuditCorrupt("broken audit chain at the tail")
        return
    if not covers_file:
        raise AuditCorrupt("audit tail is missing its preceding linked record")


def _validate_tail_records(records, covers_file):
    """Require valid hashes and a complete link for the bounded tail window."""
    for number, record in enumerate(records, start=1):
        _check_record_hash(record, number)
    _check_tail_genesis(records, covers_file)
    _check_tail_link(records, covers_file)


def _previous_hash(descriptor, size):
    """Resolve the tail hash while verifying the last one or two linked lines."""
    lines, covers_file = _tail_complete_lines(descriptor, size, 2)
    if not lines:
        return GENESIS_HASH
    records = [_decode_line(raw, 0) for raw in lines]
    _validate_tail_records(records, covers_file)
    return records[-1]["record_hash"]


def _append_bytes(descriptor, encoded):
    """Append all bytes to one O_APPEND descriptor with bounded progress."""
    view = memoryview(encoded)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("audit append made no progress")
        view = view[written:]


def _open_audit(path):
    """Open one owner-only audit file for append without following symlinks."""
    flags = (
        os.O_RDWR | os.O_CREAT | os.O_APPEND
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(path, flags, 0o600)
    try:
        checked_audit_file(os.fstat(descriptor))
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _append_locked(descriptor, base):
    """Append one chain-linked record under an already-held exclusive lock."""
    info = os.fstat(descriptor)
    checked_audit_file(info)
    previous = _previous_hash(descriptor, info.st_size)
    body = {**base, "previous_hash": previous}
    record_hash = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    full = canonical_record({**body, "record_hash": record_hash})
    _append_bytes(descriptor, _canonical_bytes(full) + b"\n")
    os.fsync(descriptor)
    return full


class AuditLog:
    """Append canonical JSON Lines records with an owner-only hash chain."""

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
        """Validate, chain-link, write and fsync one canonical audit line."""
        if not isinstance(record, Mapping):
            raise TypeError("audit record must be a mapping")
        if HASH_FIELDS & set(record):
            raise ValueError("hash chain fields are managed by the audit log")
        base = canonical_record(record)
        descriptor = _open_audit(self.path)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                saved = _append_locked(descriptor, base)
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
        self.sync_parent()
        return saved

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
                return self._truncate_locked(descriptor)
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    @staticmethod
    def _truncate_locked(descriptor):
        """Trim a partial final fragment while holding the exclusive lock."""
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

    def read_complete_records(self):
        """Return (verified_records, trailing_bytes) without hiding a partial line."""
        complete, trailing = split_complete_tail(_read_audit_bytes(self.path))
        return decode_complete_lines(complete), trailing

    def read_records(self):
        """Return all verified records, raising on an incomplete trailing line."""
        records, trailing = self.read_complete_records()
        if trailing:
            raise AuditCorrupt(f"incomplete trailing audit record ({trailing} bytes)")
        return records

    def chain_head(self):
        """Verify the complete log and return its final record_hash or None."""
        records, trailing = self.read_complete_records()
        if trailing:
            raise AuditCorrupt(f"incomplete trailing audit record ({trailing} bytes)")
        return None if not records else records[-1]["record_hash"]
