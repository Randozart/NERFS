# SPDX-License-Identifier: GPL-2.0-only
"""Sign and verify launcher origin grants with OpenSSL Ed25519 and Briev policy."""

import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

I64 = ctypes.c_int64
CSTR = ctypes.c_char_p

MAX_GRANT_FILE_BYTES = 16384
MAX_KEY_FILE_BYTES = 16384
OPENSSL_TIMEOUT_SECONDS = 10
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

GRANT_FIELDS = (
    "version",
    "workspace",
    "operation",
    "prefix",
    "uses",
    "client_uid",
    "session_id",
    "session_nonce",
    "issued_ns",
    "deadline_ns",
    "launcher_id",
)
RECORD_FIELDS = frozenset((*GRANT_FIELDS, "signature"))


class OriginError(ValueError):
    """An origin grant, key file or OpenSSL operation failed closed."""


@dataclass(frozen=True)
class OriginGrant:
    """One launcher-issued workspace scope bound to a live broker session."""

    workspace: str
    operation: str
    prefix: bool
    uses: int
    client_uid: int
    session_id: str
    session_nonce: str
    issued_ns: int
    deadline_ns: int
    launcher_id: str
    version: int = 1


def _library_path():
    """Locate the compiled Briev origin policy library."""
    candidates = []
    configured = os.environ.get("NERFS_ORIGIN_LIB")
    if configured:
        candidates.append(Path(configured))
    here = Path(__file__).resolve().parent
    candidates.extend((here / "libnerfs-origin.so", here / "origin.so"))
    build_dir = os.environ.get("BUILD_DIR", "/scratch/briev-builds/nerfs")
    candidates.append(Path(build_dir) / "origin.so")
    candidates.append(Path("/scratch/briev-builds/nerfs/origin.so"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError(
        "origin policy library not found; run `make origin-lib` or set "
        "NERFS_ORIGIN_LIB"
    )


LIBRARY = _library_path()
_lib = ctypes.CDLL(str(LIBRARY))
_init = getattr(_lib, "__briev_init_state", None)
if _init is not None:
    _init.argtypes = []
    _init.restype = ctypes.c_void_p
    _init()


def _signature(name, arguments, result):
    """Bind one pure Briev origin export with an explicit C ABI."""
    function = getattr(_lib, name)
    function.argtypes = arguments
    function.restype = result
    return function


_max_uses = _signature("nerfs_origin_max_uses", [], I64)
_max_ttl_ns = _signature("nerfs_origin_max_ttl_ns", [], I64)
_deadline_ok = _signature("nerfs_origin_deadline_ok", [I64, I64, I64], I64)
_live = _signature("nerfs_origin_live", [I64, I64, I64], I64)
_fields_valid = _signature("nerfs_origin_fields_valid", [I64] * 5, I64)
_text_ok = _signature("nerfs_origin_text_ok", [CSTR, I64, I64], I64)
_hex_exact = _signature("nerfs_origin_hex_exact", [CSTR, I64], I64)

MAX_USES = _max_uses()
MAX_TTL_NS = _max_ttl_ns()


def _path(value, label):
    """Normalize a path-like API argument without accepting byte paths."""
    if isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{label} must be a text path")
    try:
        return Path(os.fspath(value))
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error


def _require_int(value, label):
    """Require a concrete signed 64-bit integer and reject JSON booleans."""
    if type(value) is not int:
        raise TypeError(f"{label} must be an integer")
    if value < -(1 << 63) or value > (1 << 63) - 1:
        raise OriginError(f"{label} is outside the signed 64-bit range")
    return value


def _require_text(value, label):
    """Require an ordinary Python string field."""
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    return value


def _encode_text(value, label):
    """Encode one validated text field losslessly as lowercase UTF-8 hex."""
    _require_text(value, label)
    try:
        return value.encode("utf-8").hex().encode("ascii")
    except UnicodeEncodeError as error:
        raise OriginError(f"{label} is not valid UTF-8") from error


def _check_grant_numeric(grant):
    """Validate scalar fields and the signed deadline through Briev."""
    version = _require_int(grant.version, "version")
    uses = _require_int(grant.uses, "uses")
    client_uid = _require_int(grant.client_uid, "client_uid")
    issued_ns = _require_int(grant.issued_ns, "issued_ns")
    deadline_ns = _require_int(grant.deadline_ns, "deadline_ns")
    if _fields_valid(version, uses, client_uid, issued_ns, deadline_ns) != 1:
        raise OriginError("origin grant numeric fields are out of bounds")
    if _deadline_ok(issued_ns, deadline_ns - issued_ns, deadline_ns) != 1:
        raise OriginError("origin grant deadline is invalid")


def _check_grant_text(grant):
    """Validate UTF-8 identifiers and fixed-width lowercase hex fields."""
    checks = (
        (grant.workspace, "workspace", 1, 128),
        (grant.operation, "operation", 1, 128),
        (grant.session_id, "session_id", 1, 128),
    )
    for value, label, minimum, maximum in checks:
        if _text_ok(_encode_text(value, label), minimum, maximum) != 1:
            raise OriginError(f"{label} must contain {minimum}..{maximum} code points")
    nonce = _encode_text(grant.session_nonce, "session_nonce")
    if _hex_exact(nonce, 64) != 1:
        raise OriginError("session_nonce must be 32 lowercase hex bytes")
    launcher = _encode_text(grant.launcher_id, "launcher_id")
    if _hex_exact(launcher, 64) != 1:
        raise OriginError("launcher_id must be a 64-digit lowercase hex key id")


def _validate_grant(grant):
    """Validate grant types, bounds and identifier formats through Briev."""
    if not isinstance(grant, OriginGrant):
        raise TypeError("grant must be an OriginGrant")
    if type(grant.prefix) is not bool:
        raise TypeError("prefix must be a boolean")
    _check_grant_numeric(grant)
    _check_grant_text(grant)


def _grant_mapping(grant):
    """Project a validated grant to its exact signed semantic fields."""
    _validate_grant(grant)
    return {
        "version": grant.version,
        "workspace": grant.workspace,
        "operation": grant.operation,
        "prefix": grant.prefix,
        "uses": grant.uses,
        "client_uid": grant.client_uid,
        "session_id": grant.session_id,
        "session_nonce": grant.session_nonce,
        "issued_ns": grant.issued_ns,
        "deadline_ns": grant.deadline_ns,
        "launcher_id": grant.launcher_id,
    }


def grant_fields(grant):
    """Return the exact semantic fields covered by an origin signature."""
    return _grant_mapping(grant)


def _canonical_json(mapping):
    """Serialize an exact mapping as compact sorted ASCII JSON bytes."""
    return json.dumps(
        mapping,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def canonical_grant_bytes(grant):
    """Return the deterministic Ed25519 message for one origin grant."""
    return _canonical_json(_grant_mapping(grant))


def _record_grant(record):
    """Construct and validate one grant from an exact record mapping."""
    try:
        grant = OriginGrant(
            workspace=record["workspace"],
            operation=record["operation"],
            prefix=record["prefix"],
            uses=record["uses"],
            client_uid=record["client_uid"],
            session_id=record["session_id"],
            session_nonce=record["session_nonce"],
            issued_ns=record["issued_ns"],
            deadline_ns=record["deadline_ns"],
            launcher_id=record["launcher_id"],
            version=record["version"],
        )
        _validate_grant(grant)
    except TypeError as error:
        raise OriginError(str(error)) from error
    return grant


def _parse_record(record):
    """Validate one signed-grant mapping without performing cryptography."""
    if not isinstance(record, Mapping):
        raise TypeError("signed grant record must be a mapping")
    if set(record.keys()) != RECORD_FIELDS:
        raise OriginError("signed grant record has missing or unknown fields")
    grant = _record_grant(record)
    signature = record["signature"]
    if not isinstance(signature, str):
        raise OriginError("signature must be a lowercase hex string")
    signature_hex = _encode_text(signature, "signature")
    if _hex_exact(signature_hex, 128) != 1:
        raise OriginError("signature must be 64 lowercase hex bytes")
    return grant, bytes.fromhex(signature)


def _checked_regular_file(path, label, *, maximum=MAX_KEY_FILE_BYTES):
    """Require a bounded regular non-symlink file and return its stat record."""
    try:
        info = os.lstat(path)
    except OSError as error:
        raise OriginError(f"{label} is unavailable") from error
    if not stat.S_ISREG(info.st_mode):
        raise OriginError(f"{label} must be a regular file")
    if info.st_size < 1 or info.st_size > maximum:
        raise OriginError(f"{label} size is out of bounds")
    return info


def _checked_private_key(path):
    """Require an owner-only regular private-key file."""
    info = _checked_regular_file(path, "private key")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise OriginError("private key must be owner-only")
    if not stat.S_IMODE(info.st_mode) & 0o400:
        raise OriginError("private key must be owner-readable")
    return info


def _openssl_environment():
    """Expose only the executable path and locale to the OpenSSL helper."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
    }


def _run_openssl(arguments, *, input_bytes=None, check=True):
    """Run OpenSSL without a shell and convert operational failures."""
    binary = shutil.which("openssl")
    if binary is None:
        raise OriginError("openssl executable is unavailable")
    try:
        result = subprocess.run(
            [binary, *arguments],
            input=input_bytes,
            capture_output=True,
            timeout=OPENSSL_TIMEOUT_SECONDS,
            check=False,
            env=_openssl_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise OriginError("OpenSSL operation did not complete") from error
    if check and result.returncode != 0:
        raise OriginError("OpenSSL operation failed")
    return result


def _write_all(descriptor, data):
    """Write all bytes or raise without silently accepting short progress."""
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OriginError("file write made no progress")
        view = view[written:]


def _write_private_file(path, data):
    """Write one temporary private file without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, data)
    finally:
        os.close(descriptor)


def _read_ed25519_public_der(path):
    """Read and validate the fixed-rate Ed25519 SubjectPublicKeyInfo."""
    _checked_regular_file(path, "public key")
    result = _run_openssl(
        ["pkey", "-pubin", "-in", str(path), "-outform", "DER"]
    )
    der = result.stdout
    if len(der) != 44 or not der.startswith(_ED25519_SPKI_PREFIX):
        raise OriginError("public key must be an Ed25519 key")
    return der


def public_key_id(public_key_path):
    """Return the SHA-256 identifier of one Ed25519 public key."""
    path = _path(public_key_path, "public key path")
    return hashlib.sha256(_read_ed25519_public_der(path)).hexdigest()


def _sign_message(private_path, message):
    """Sign raw message bytes with an Ed25519 private key."""
    with tempfile.TemporaryDirectory(prefix="nerfs-origin-") as directory:
        message_path = Path(directory) / "message"
        _write_private_file(message_path, message)
        result = _run_openssl(
            [
                "pkeyutl", "-sign", "-inkey", str(private_path),
                "-rawin", "-in", str(message_path),
            ]
        )
    if len(result.stdout) != 64:
        raise OriginError("private key did not produce an Ed25519 signature")
    return result.stdout


def _verify_message(public_path, message, signature):
    """Verify raw Ed25519 signature bytes against an Ed25519 public key."""
    if len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory(prefix="nerfs-origin-") as directory:
        message_path = Path(directory) / "message"
        signature_path = Path(directory) / "signature"
        _write_private_file(message_path, message)
        _write_private_file(signature_path, signature)
        result = _run_openssl(
            [
                "pkeyutl", "-verify", "-pubin", "-inkey", str(public_path),
                "-rawin", "-in", str(message_path),
                "-sigfile", str(signature_path),
            ],
            check=False,
        )
    return result.returncode == 0


def sign_message(private_key_path, message):
    """Sign arbitrary message bytes with an owner-only Ed25519 private key."""
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError("message must be bytes-like")
    private = _path(private_key_path, "private key path")
    _checked_private_key(private)
    return _sign_message(private, bytes(message))


def verify_message(public_key_path, message, signature):
    """Verify raw message bytes and a 64-byte Ed25519 signature."""
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError("message must be bytes-like")
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        raise TypeError("signature must be bytes-like")
    public = _path(public_key_path, "public key path")
    _checked_regular_file(public, "public key")
    return _verify_message(public, bytes(message), bytes(signature))


def _publish_new_file(path, data, mode):
    """Create one destination exactly once with an owner-selected mode."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError as error:
        raise OriginError(f"refusing to overwrite existing file: {path.name}") from error
    except OSError as error:
        raise OriginError(f"cannot create destination file: {path.name}") from error
    try:
        os.fchmod(descriptor, mode)
        _write_all(descriptor, data)
        os.fsync(descriptor)
    except BaseException:
        os.close(descriptor)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    else:
        os.close(descriptor)


def generate_keypair(private_path, public_path):
    """Generate a new Ed25519 keypair and return its public-key identifier."""
    private = _path(private_path, "private key path")
    public = _path(public_path, "public key path")
    private_absolute = Path(os.path.abspath(private))
    public_absolute = Path(os.path.abspath(public))
    if private_absolute == public_absolute:
        raise OriginError("private and public key paths must differ")
    for destination in (private_absolute, public_absolute):
        if os.path.lexists(destination):
            raise OriginError(f"refusing to overwrite existing path: {destination.name}")
        if not destination.parent.is_dir():
            raise OriginError("key destination parent directory is missing")
    with tempfile.TemporaryDirectory(
        prefix=".nerfs-origin-key-", dir=str(private_absolute.parent)
    ) as directory:
        private_temp = Path(directory) / "private.pem"
        public_temp = Path(directory) / "public.pem"
        _run_openssl(
            ["genpkey", "-algorithm", "ED25519", "-out", str(private_temp)]
        )
        _run_openssl(
            ["pkey", "-in", str(private_temp), "-pubout", "-out", str(public_temp)]
        )
        public_der = _read_ed25519_public_der(public_temp)
        private_bytes = private_temp.read_bytes()
        public_bytes = public_temp.read_bytes()
    _publish_new_file(private_absolute, private_bytes, 0o600)
    try:
        _publish_new_file(public_absolute, public_bytes, 0o644)
    except BaseException:
        try:
            os.unlink(private_absolute)
        except OSError:
            pass
        raise
    return hashlib.sha256(public_der).hexdigest()


def sign_grant(grant, private_key_path, public_key_path):
    """Sign one validated origin grant and return its exact flat record."""
    _validate_grant(grant)
    private = _path(private_key_path, "private key path")
    public = _path(public_key_path, "public key path")
    _checked_private_key(private)
    public_id = public_key_id(public)
    if grant.launcher_id != public_id:
        raise OriginError("launcher_id does not match the selected public key")
    message = canonical_grant_bytes(grant)
    signature = _sign_message(private, message)
    if not _verify_message(public, message, signature):
        raise OriginError("private key does not match the selected public key")
    record = _grant_mapping(grant)
    record["signature"] = signature.hex()
    return record


def _validate_expected_bindings(expected_nonce, expected_client_uid):
    """Validate optional expected nonce and UID values before verification."""
    if expected_nonce is not None:
        nonce_hex = _encode_text(expected_nonce, "expected_nonce")
        if _hex_exact(nonce_hex, 64) != 1:
            raise OriginError("expected_nonce must be 32 lowercase hex bytes")
    if expected_client_uid is not None and type(expected_client_uid) is not int:
        raise TypeError("expected_client_uid must be an integer")


def _require_matching_launcher(grant, public):
    """Require the signed launcher id to equal this public key's fingerprint."""
    if grant.launcher_id != public_key_id(public):
        raise OriginError("origin grant launcher_id does not match public key")


def _require_live_grant(grant, now_ns):
    """Require the grant to be live at the broker-supplied boot-clock time."""
    if _live(now_ns, grant.issued_ns, grant.deadline_ns) != 1:
        raise OriginError("origin grant is expired or not yet valid")


def _require_matching_bindings(grant, expected_nonce, expected_client_uid):
    """Require optional session nonce and client UID bindings to match."""
    if expected_nonce is not None and grant.session_nonce != expected_nonce:
        raise OriginError("origin grant session nonce does not match")
    if expected_client_uid is not None and grant.client_uid != expected_client_uid:
        raise OriginError("origin grant client UID does not match")


def verify_grant(record, public_key_path, now_ns, expected_nonce=None,
                 expected_client_uid=None):
    """Verify one signed grant and return its validated semantic value."""
    if not isinstance(record, Mapping):
        raise TypeError("signed grant record must be a mapping")
    _require_int(now_ns, "now_ns")
    if now_ns < 0:
        raise OriginError("now_ns must be non-negative")
    _validate_expected_bindings(expected_nonce, expected_client_uid)
    grant, signature = _parse_record(record)
    public = _path(public_key_path, "public key path")
    _require_matching_launcher(grant, public)
    if not _verify_message(public, canonical_grant_bytes(grant), signature):
        raise OriginError("origin grant signature is invalid")
    _require_live_grant(grant, now_ns)
    _require_matching_bindings(grant, expected_nonce, expected_client_uid)
    return grant


def _reject_json_constant(value):
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise OriginError(f"invalid JSON constant: {value}")


def _strict_object(pairs):
    """Reject duplicate JSON object keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise OriginError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _validated_record_copy(record):
    """Parse and validate one record, returning a plain exact-fields copy."""
    grant, signature = _parse_record(record)
    result = _grant_mapping(grant)
    result["signature"] = signature.hex()
    return result


def _unlink_quietly(path):
    """Remove a private temporary file without masking the primary failure."""
    try:
        os.unlink(path)
    except OSError:
        pass


def _prepare_grant_destination(destination):
    """Require a controlled parent and a regular owner-owned destination."""
    if not destination.parent.is_dir():
        raise OriginError("signed grant parent directory is missing")
    if not os.path.lexists(destination):
        return
    info = os.lstat(destination)
    if not stat.S_ISREG(info.st_mode):
        raise OriginError("signed grant destination must be a regular file")
    if info.st_uid != os.geteuid():
        raise OriginError("signed grant destination must be owned by current user")


def _replace_grant_file(destination, encoded):
    """Atomically replace one owner-only signed grant file."""
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=".nerfs-origin-grant-", dir=str(destination.parent)
        )
        temporary = Path(name)
        try:
            os.fchmod(descriptor, 0o600)
            _write_all(descriptor, encoded)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, destination)
        temporary = None
    except OSError as error:
        raise OriginError("signed grant could not be written") from error
    finally:
        if temporary is not None:
            _unlink_quietly(temporary)


def save_signed_grant(record, path):
    """Atomically persist a validated signed grant as owner-only JSON."""
    destination = _path(path, "signed grant path")
    _prepare_grant_destination(destination)
    normalized = _validated_record_copy(record)
    _replace_grant_file(destination, _canonical_json(normalized) + b"\n")
    return normalized


def _read_grant_bytes(source):
    """Read one bounded regular grant file with no symlink following."""
    _checked_regular_file(source, "signed grant file", maximum=MAX_GRANT_FILE_BYTES)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(source, flags)
    except OSError as error:
        raise OriginError("signed grant file is unavailable") from error
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size < 1
            or info.st_size > MAX_GRANT_FILE_BYTES
        ):
            raise OriginError("signed grant file is invalid")
        chunks = []
        remaining = MAX_GRANT_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise OriginError("signed grant file could not be read") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_GRANT_FILE_BYTES:
        raise OriginError("signed grant file is too large")
    return raw


def _decode_grant_json(raw):
    """Decode strict JSON while rejecting duplicate keys and constants."""
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
        if isinstance(error, OriginError):
            raise
        raise OriginError("signed grant file is not valid JSON") from error
    if not isinstance(parsed, dict):
        raise OriginError("signed grant file must contain a JSON object")
    return parsed


def load_signed_grant(path):
    """Load and structurally validate one bounded signed grant JSON file."""
    source = _path(path, "signed grant path")
    return _validated_record_copy(_decode_grant_json(_read_grant_bytes(source)))
