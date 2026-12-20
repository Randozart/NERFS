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
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p

GENESIS_HASH = "0" * 64
HASH_FIELDS = frozenset({"previous_hash", "record_hash"})
AUDIT_TAIL_LIMIT = 1_048_576
AUDIT_LINE_LIMIT = 16_384
CHECKPOINT_VERSION = 1
MAX_CHECKPOINT_FILE_BYTES = 8192
CHECKPOINT_DOMAIN = b"nerfs-audit-checkpoint-v1\0"
CHECKPOINT_FIELDS = frozenset({
    "version", "log_id", "entry_count", "chain_head", "issued_ns",
    "signer_id", "signature",
})
HEX_DIGITS = frozenset("0123456789abcdef")
MAX_SIGNED_64 = (1 << 63) - 1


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


class CheckpointError(ValueError):
    """A signed audit checkpoint or its relation to a log failed closed."""


@dataclass(frozen=True)
class CheckpointSigner:
    """Operator-selected Ed25519 key and log label for one checkpoint."""

    log_id: str
    private_key: Path
    public_key: Path


@dataclass(frozen=True)
class AuditCheckpoint:
    """One signed statement binding a log label to an exact chain prefix."""

    log_id: str
    entry_count: int
    chain_head: str
    issued_ns: int
    signer_id: str
    signature: str
    version: int = CHECKPOINT_VERSION


def _checkpoint_path(value, label):
    """Normalize one text path without accepting byte paths."""
    if isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{label} must be a text path")
    try:
        return Path(os.fspath(value))
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error


def _require_checkpoint_int(value, label, minimum=0, maximum=MAX_SIGNED_64):
    """Require one bounded concrete integer and reject booleans."""
    if type(value) is not int:
        raise TypeError(f"{label} must be an integer")
    if value < minimum or value > maximum:
        raise CheckpointError(f"{label} is outside the allowed range")
    return value


def _require_hex(value, length, label):
    """Require one fixed-width lowercase hexadecimal field."""
    if not isinstance(value, str) or len(value) != length or any(
        character not in HEX_DIGITS for character in value
    ):
        raise CheckpointError(f"{label} must be {length} lowercase hex digits")
    return value


def _require_log_id(value):
    """Require a bounded valid Unicode audit-log label."""
    if not isinstance(value, str):
        raise TypeError("log_id must be a string")
    try:
        encoded = encode_text(value)
    except UnicodeEncodeError as error:
        raise CheckpointError("log_id is not valid UTF-8") from error
    if _audit_text_ok(encoded, 1, 128) != 1:
        raise CheckpointError("log_id must contain 1..128 Unicode code points")
    return value


def _validate_checkpoint(checkpoint):
    """Validate every signed-checkpoint field through Briev hash/text policy."""
    if not isinstance(checkpoint, AuditCheckpoint):
        raise TypeError("checkpoint must be an AuditCheckpoint")
    if type(checkpoint.version) is not int or checkpoint.version != CHECKPOINT_VERSION:
        raise CheckpointError("unsupported audit checkpoint version")
    _require_log_id(checkpoint.log_id)
    _require_checkpoint_int(checkpoint.entry_count, "entry_count")
    _require_hex(checkpoint.chain_head, 64, "chain_head")
    _require_checkpoint_int(checkpoint.issued_ns, "issued_ns")
    _require_hex(checkpoint.signer_id, 64, "signer_id")
    _require_hex(checkpoint.signature, 128, "signature")
    return checkpoint


def _checkpoint_body(checkpoint):
    """Project the signed semantic fields of one checkpoint."""
    _validate_checkpoint(checkpoint)
    return {
        "version": checkpoint.version,
        "log_id": checkpoint.log_id,
        "entry_count": checkpoint.entry_count,
        "chain_head": checkpoint.chain_head,
        "issued_ns": checkpoint.issued_ns,
        "signer_id": checkpoint.signer_id,
    }


def _checkpoint_mapping(checkpoint):
    """Project one checkpoint including its detached signature."""
    body = _checkpoint_body(checkpoint)
    body["signature"] = checkpoint.signature
    return body


def _checkpoint_message(checkpoint):
    """Return domain-separated canonical bytes signed by the operator key."""
    return CHECKPOINT_DOMAIN + _canonical_bytes(_checkpoint_body(checkpoint))


def _checkpoint_owner_ok(info):
    """Report whether lstat metadata describes an owner-owned regular file."""
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and not (stat.S_IMODE(info.st_mode) & 0o077)
        and bool(stat.S_IMODE(info.st_mode) & 0o400)
    )


def _checkpoint_size_ok(size):
    """Report whether one checkpoint file has a bounded nonempty size."""
    return 2 <= size <= MAX_CHECKPOINT_FILE_BYTES


def _checkpoint_file_info(path):
    """Require one bounded owner-only regular checkpoint file."""
    try:
        info = os.lstat(path)
    except OSError as error:
        raise CheckpointError("audit checkpoint is unavailable") from error
    if not _checkpoint_owner_ok(info):
        raise CheckpointError("audit checkpoint must be an owner-only regular file")
    if not _checkpoint_size_ok(info.st_size):
        raise CheckpointError("audit checkpoint size is out of bounds")
    return info


def _read_checkpoint_bytes(path):
    """Read one bounded checkpoint without following symlinks."""
    _checkpoint_file_info(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError("audit checkpoint is unavailable") from error
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_size > MAX_CHECKPOINT_FILE_BYTES
        ):
            raise CheckpointError("audit checkpoint changed or is invalid")
        chunks = []
        remaining = MAX_CHECKPOINT_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise CheckpointError("audit checkpoint could not be read") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_CHECKPOINT_FILE_BYTES:
        raise CheckpointError("audit checkpoint is too large")
    return raw


def _decode_checkpoint_json(raw):
    """Decode strict UTF-8 JSON for one checkpoint object."""
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise CheckpointError("audit checkpoint is not valid JSON") from error
    if not isinstance(parsed, dict):
        raise CheckpointError("audit checkpoint must contain a JSON object")
    return parsed


def _record_checkpoint(parsed):
    """Construct and validate one checkpoint from an exact parsed mapping."""
    if set(parsed) != CHECKPOINT_FIELDS:
        raise CheckpointError("audit checkpoint has missing or unknown fields")
    checkpoint = AuditCheckpoint(
        log_id=parsed["log_id"],
        entry_count=parsed["entry_count"],
        chain_head=parsed["chain_head"],
        issued_ns=parsed["issued_ns"],
        signer_id=parsed["signer_id"],
        signature=parsed["signature"],
        version=parsed["version"],
    )
    return _validate_checkpoint(checkpoint)


def load_checkpoint(path):
    """Load and validate one canonical owner-only signed checkpoint file."""
    source = _checkpoint_path(path, "audit checkpoint path")
    raw = _read_checkpoint_bytes(source)
    checkpoint = _record_checkpoint(_decode_checkpoint_json(raw))
    if _canonical_bytes(_checkpoint_mapping(checkpoint)) + b"\n" != raw:
        raise CheckpointError("audit checkpoint is not canonical")
    return checkpoint


def _fsync_directory(path):
    """Persist a checkpoint directory entry after atomic replacement."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def save_checkpoint(checkpoint, path):
    """Atomically publish one validated owner-only checkpoint file."""
    _validate_checkpoint(checkpoint)
    destination = _checkpoint_path(path, "audit checkpoint path")
    if not destination.parent.is_dir():
        raise CheckpointError("audit checkpoint parent directory is missing")
    if os.path.lexists(destination):
        info = os.lstat(destination)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise CheckpointError("audit checkpoint destination is unsafe")
    data = _canonical_bytes(_checkpoint_mapping(checkpoint)) + b"\n"
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=".nerfs-audit-checkpoint-", dir=str(destination.parent)
        )
        temporary = Path(name)
        try:
            os.fchmod(descriptor, 0o600)
            _append_bytes(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, destination)
        temporary = None
        _fsync_directory(destination.parent)
    except OSError as error:
        raise CheckpointError("audit checkpoint could not be written") from error
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def _validated_signer(signer):
    """Require one structured checkpoint signer with a valid log label."""
    if not isinstance(signer, CheckpointSigner):
        raise TypeError("signer must be a CheckpointSigner")
    _require_log_id(signer.log_id)
    return signer


def _checkpoint_time(now_ns):
    """Accept a bounded timestamp or read the broker boot clock."""
    value = time.clock_gettime_ns(time.CLOCK_BOOTTIME) if now_ns is None else now_ns
    return _require_checkpoint_int(value, "now_ns")


def sign_checkpoint(log_path, signer, now_ns=None):
    """Sign the current verified chain head as one domain-separated checkpoint."""
    signer = _validated_signer(signer)
    records = AuditLog(log_path).read_records()
    chain_head = records[-1]["record_hash"] if records else GENESIS_HASH
    from workspace_origin import public_key_id, sign_message, verify_message
    signer_id = public_key_id(signer.public_key)
    body = {
        "version": CHECKPOINT_VERSION,
        "log_id": signer.log_id,
        "entry_count": len(records),
        "chain_head": chain_head,
        "issued_ns": _checkpoint_time(now_ns),
        "signer_id": signer_id,
    }
    message = CHECKPOINT_DOMAIN + _canonical_bytes(body)
    signature = sign_message(signer.private_key, message)
    if not verify_message(signer.public_key, message, signature):
        raise CheckpointError("private key does not match the checkpoint public key")
    checkpoint = AuditCheckpoint(
        signer.log_id, len(records), chain_head, body["issued_ns"], signer_id,
        signature.hex(),
    )
    return _validate_checkpoint(checkpoint)


def verify_checkpoint(checkpoint, public_key_path, expected_log_id=None):
    """Verify a checkpoint's signature, signer ID and optional log label."""
    _validate_checkpoint(checkpoint)
    if expected_log_id is not None:
        _require_log_id(expected_log_id)
        if checkpoint.log_id != expected_log_id:
            raise CheckpointError("audit checkpoint log_id mismatch")
    from workspace_origin import public_key_id, verify_message
    if public_key_id(public_key_path) != checkpoint.signer_id:
        raise CheckpointError("audit checkpoint signer_id does not match public key")
    signature = bytes.fromhex(checkpoint.signature)
    if not verify_message(public_key_path, _checkpoint_message(checkpoint), signature):
        raise CheckpointError("audit checkpoint signature is invalid")
    return checkpoint


def verify_log_prefix(log_path, checkpoint):
    """Require the verified log to contain the checkpoint's exact chain prefix."""
    _validate_checkpoint(checkpoint)
    records = AuditLog(log_path).read_records()
    if checkpoint.entry_count > len(records):
        raise CheckpointError("audit log is shorter than its signed checkpoint")
    if checkpoint.entry_count == 0:
        if checkpoint.chain_head != GENESIS_HASH:
            raise CheckpointError("empty checkpoint must bind the genesis hash")
    elif records[checkpoint.entry_count - 1]["record_hash"] != checkpoint.chain_head:
        raise CheckpointError("audit log does not contain the signed checkpoint head")
    return len(records)


def verify_log_against_checkpoint(log_path, checkpoint_path, public_key_path,
                                  expected_log_id=None):
    """Verify checkpoint authenticity and its prefix inside the full audit log."""
    checkpoint = load_checkpoint(checkpoint_path)
    verify_checkpoint(checkpoint, public_key_path, expected_log_id)
    verify_log_prefix(log_path, checkpoint)
    return checkpoint


def initialize_checkpoint(log_path, checkpoint_path, signer, now_ns=None):
    """Create one signed genesis checkpoint only for an absent empty log."""
    signer = _validated_signer(signer)
    destination = _checkpoint_path(checkpoint_path, "audit checkpoint path")
    if os.path.lexists(destination):
        raise CheckpointError("audit checkpoint already exists")
    if AuditLog(log_path).read_records():
        raise CheckpointError("audit log is not empty; use update_checkpoint")
    checkpoint = sign_checkpoint(log_path, signer, now_ns=now_ns)
    save_checkpoint(checkpoint, destination)
    return checkpoint


def update_checkpoint(log_path, checkpoint_path, signer, *,
                      previous_public_key_path=None):
    """Verify an existing checkpoint prefix, then sign and publish a newer head."""
    signer = _validated_signer(signer)
    destination = _checkpoint_path(checkpoint_path, "audit checkpoint path")
    previous = None
    if os.path.lexists(destination):
        previous = load_checkpoint(destination)
        verify_key = previous_public_key_path or signer.public_key
        verify_checkpoint(previous, verify_key, signer.log_id)
        verify_log_prefix(log_path, previous)
    checkpoint = sign_checkpoint(log_path, signer)
    if previous is not None and checkpoint.entry_count < previous.entry_count:
        raise CheckpointError("refusing to move the audit checkpoint backward")
    save_checkpoint(checkpoint, destination)
    return checkpoint
