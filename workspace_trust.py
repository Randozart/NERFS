# SPDX-License-Identifier: GPL-2.0-only
"""Broker challenge files and enrolled Ed25519 launcher trust stores."""

import json
import os
import secrets
import stat
import tempfile
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import workspace_origin as origin

TRUST_STORE_VERSION = 1
CHALLENGE_VERSION = 1
DEFAULT_CHALLENGE_TTL_NS = 60_000_000_000
MAX_TRUST_STORE_BYTES = 65536
MAX_CHALLENGE_FILE_BYTES = 4096
MAX_TRUST_KEYS = 1024
MAX_PUBLIC_KEY_BYTES = 16384
MAX_CHALLENGE_SESSION_ID = 128
MAX_CLIENT_UID = 2**32 - 2
MAX_SIGNED_64 = (1 << 63) - 1
TRUST_STORE_FIELDS = frozenset({"version", "keys"})
TRUSTED_KEY_FIELDS = frozenset({"launcher_id", "public_key", "status"})
CHALLENGE_FIELDS = frozenset(
    {"version", "session_id", "nonce", "client_uid", "issued_ns", "expires_ns"}
)
HEX_DIGITS = frozenset("0123456789abcdef")


class TrustError(ValueError):
    """A trust store, challenge or enrolled-key verification failed closed."""


@dataclass(frozen=True)
class OriginChallenge:
    """One broker-issued nonce and session binding for an origin handshake."""

    session_id: str
    nonce: str
    client_uid: int
    issued_ns: int
    expires_ns: int
    version: int = CHALLENGE_VERSION


def _path(value, label):
    """Normalize one text path without accepting byte paths."""
    if isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{label} must be a text path")
    try:
        return Path(os.fspath(value))
    except TypeError as error:
        raise TypeError(f"{label} must be a path") from error


def _require_int(value, label, minimum, maximum):
    """Require one bounded concrete integer and reject booleans."""
    if type(value) is not int:
        raise TypeError(f"{label} must be an integer")
    if value < minimum or value > maximum:
        raise TrustError(f"{label} is outside the allowed range")
    return value


def _require_hex64(value, label):
    """Require exactly 64 lowercase hexadecimal digits."""
    if not isinstance(value, str) or len(value) != 64 or any(
        character not in HEX_DIGITS for character in value
    ):
        raise TrustError(f"{label} must be 64 lowercase hex digits")
    return value


def _require_session_id(value):
    """Require a bounded valid Unicode session identifier."""
    if not isinstance(value, str):
        raise TypeError("session_id must be a string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise TrustError("session_id is not valid UTF-8") from error
    if not 1 <= len(value) <= MAX_CHALLENGE_SESSION_ID:
        raise TrustError("session_id must contain 1..128 Unicode code points")
    return value


def _canonical_json(mapping):
    """Serialize an exact mapping as compact sorted ASCII JSON bytes."""
    return json.dumps(
        mapping, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def _reject_json_constant(value):
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise TrustError(f"invalid JSON constant: {value}")


def _strict_object(pairs):
    """Reject duplicate JSON object keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise TrustError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _decode_json(raw, label):
    """Decode strict UTF-8 JSON object bytes."""
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
        if isinstance(error, TrustError):
            raise
        raise TrustError(f"{label} is not valid JSON") from error
    if not isinstance(parsed, dict):
        raise TrustError(f"{label} must contain a JSON object")
    return parsed


def _owner_file_problem(info, label, *, maximum, exact_mode):
    """Return the first owner-file policy violation, or None when valid."""
    if not stat.S_ISREG(info.st_mode):
        return f"{label} must be a regular file"
    if info.st_uid != os.geteuid():
        return f"{label} must be owned by the current user"
    if exact_mode and stat.S_IMODE(info.st_mode) != 0o600:
        return f"{label} must have mode 0600"
    if info.st_size < 1 or info.st_size > maximum:
        return f"{label} size is out of bounds"
    return None


def _checked_owner_file(path, label, *, maximum, exact_mode=True):
    """Require a bounded regular file owned by the current user."""
    try:
        info = os.lstat(path)
    except OSError as error:
        raise TrustError(f"{label} is unavailable") from error
    problem = _owner_file_problem(
        info, label, maximum=maximum, exact_mode=exact_mode
    )
    if problem is not None:
        raise TrustError(problem)
    return info


def _read_descriptor(descriptor, maximum, label):
    """Read at most maximum plus one byte to detect concurrent growth."""
    chunks = []
    remaining = maximum + 1
    while remaining > 0:
        chunk = os.read(descriptor, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    raw = b"".join(chunks)
    if len(raw) > maximum:
        raise TrustError(f"{label} is too large")
    return raw


def _read_regular_file(path, label, *, maximum, exact_mode=True):
    """Read one bounded regular file without following a symlink."""
    _checked_owner_file(path, label, maximum=maximum, exact_mode=exact_mode)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise TrustError(f"{label} is unavailable") from error
    try:
        info = os.fstat(descriptor)
        problem = _owner_file_problem(
            info, label, maximum=maximum, exact_mode=exact_mode
        )
        if problem is not None:
            raise TrustError(f"{label} changed or is invalid")
        raw = _read_descriptor(descriptor, maximum, label)
    except OSError as error:
        raise TrustError(f"{label} could not be read") from error
    finally:
        os.close(descriptor)
    return raw


def _write_all(descriptor, data):
    """Write all bytes or raise without accepting silent short progress."""
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("file write made no progress")
        view = view[written:]


def _prepare_destination(path, label):
    """Require a controlled parent and a non-symlink owner-owned destination."""
    if not path.parent.is_dir():
        raise TrustError(f"{label} parent directory is missing")
    if not os.path.lexists(path):
        return
    try:
        info = os.lstat(path)
    except OSError as error:
        raise TrustError(f"{label} cannot be inspected") from error
    if not stat.S_ISREG(info.st_mode):
        raise TrustError(f"{label} must be a regular file")
    if info.st_uid != os.geteuid():
        raise TrustError(f"{label} must be owned by the current user")


def _atomic_write(path, data, label):
    """Atomically publish one owner-only file with mode 0600."""
    _prepare_destination(path, label)
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=".nerfs-trust-", dir=str(path.parent)
        )
        temporary = Path(name)
        try:
            os.fchmod(descriptor, 0o600)
            _write_all(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, path)
        temporary = None
    except OSError as error:
        raise TrustError(f"{label} could not be written") from error
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _validate_challenge(challenge):
    """Validate one challenge object without touching the filesystem."""
    if not isinstance(challenge, OriginChallenge):
        raise TypeError("challenge must be an OriginChallenge")
    _require_int(challenge.version, "version", CHALLENGE_VERSION, CHALLENGE_VERSION)
    _require_session_id(challenge.session_id)
    _require_hex64(challenge.nonce, "nonce")
    _require_int(challenge.client_uid, "client_uid", 0, MAX_CLIENT_UID)
    issued = _require_int(challenge.issued_ns, "issued_ns", 0, MAX_SIGNED_64)
    expires = _require_int(challenge.expires_ns, "expires_ns", 0, MAX_SIGNED_64)
    if expires <= issued:
        raise TrustError("challenge expiry must be after issuance")
    if expires - issued > origin.MAX_TTL_NS:
        raise TrustError("challenge TTL exceeds the policy bound")


def new_challenge(session_id, client_uid, now_ns, ttl_ns=DEFAULT_CHALLENGE_TTL_NS):
    """Create one fresh broker challenge with a random 32-byte nonce."""
    _require_session_id(session_id)
    _require_int(client_uid, "client_uid", 0, MAX_CLIENT_UID)
    issued = _require_int(now_ns, "now_ns", 0, MAX_SIGNED_64)
    ttl = _require_int(ttl_ns, "ttl_ns", 1, origin.MAX_TTL_NS)
    if issued > MAX_SIGNED_64 - ttl:
        raise TrustError("challenge deadline overflows")
    challenge = OriginChallenge(
        session_id=session_id,
        nonce=secrets.token_hex(32),
        client_uid=client_uid,
        issued_ns=issued,
        expires_ns=issued + ttl,
    )
    _validate_challenge(challenge)
    return challenge


def _challenge_mapping(challenge):
    """Project one validated challenge into its exact stored fields."""
    _validate_challenge(challenge)
    return {
        "version": challenge.version,
        "session_id": challenge.session_id,
        "nonce": challenge.nonce,
        "client_uid": challenge.client_uid,
        "issued_ns": challenge.issued_ns,
        "expires_ns": challenge.expires_ns,
    }


def save_challenge(challenge, path):
    """Atomically persist one validated broker challenge as owner-only JSON."""
    destination = _path(path, "challenge path")
    mapping = _challenge_mapping(challenge)
    _atomic_write(destination, _canonical_json(mapping) + b"\n", "challenge file")
    return mapping


def _record_challenge(parsed):
    """Construct and validate a challenge from parsed JSON."""
    if set(parsed) != CHALLENGE_FIELDS:
        raise TrustError("challenge file has missing or unknown fields")
    challenge = OriginChallenge(
        session_id=parsed["session_id"],
        nonce=parsed["nonce"],
        client_uid=parsed["client_uid"],
        issued_ns=parsed["issued_ns"],
        expires_ns=parsed["expires_ns"],
        version=parsed["version"],
    )
    _validate_challenge(challenge)
    return challenge


def load_challenge(path):
    """Load one bounded canonical owner-only challenge file."""
    source = _path(path, "challenge path")
    raw = _read_regular_file(source, "challenge file", maximum=MAX_CHALLENGE_FILE_BYTES)
    parsed = _decode_json(raw, "challenge file")
    challenge = _record_challenge(parsed)
    if _canonical_json(_challenge_mapping(challenge)) + b"\n" != raw:
        raise TrustError("challenge file is not canonical")
    return challenge


def _key_id_from_pem(public_key):
    """Validate one Ed25519 PEM text and return its public-key fingerprint."""
    if not isinstance(public_key, str):
        raise TrustError("public_key must be a string")
    try:
        encoded = public_key.encode("ascii")
    except UnicodeEncodeError as error:
        raise TrustError("public_key must be ASCII PEM") from error
    if not encoded or len(encoded) > MAX_PUBLIC_KEY_BYTES or b"\0" in encoded:
        raise TrustError("public_key size or bytes are invalid")
    with tempfile.TemporaryDirectory(prefix="nerfs-trust-key-") as directory:
        key_path = Path(directory) / "public.pem"
        descriptor = os.open(
            key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        try:
            os.fchmod(descriptor, 0o600)
            _write_all(descriptor, encoded)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            return origin.public_key_id(key_path)
        except origin.OriginError as error:
            raise TrustError(f"invalid Ed25519 public key: {error}") from error


def _normalize_pem(text):
    """Normalize PEM whitespace while preserving the exact key bytes."""
    if not isinstance(text, str):
        raise TrustError("public_key must be a string")
    normalized = text.strip() + "\n"
    if not normalized.strip():
        raise TrustError("public_key is empty")
    return normalized


def _validate_key_entry(entry, index):
    """Validate one exact trust-store key record and fingerprint."""
    if not isinstance(entry, Mapping) or set(entry) != TRUSTED_KEY_FIELDS:
        raise TrustError(f"trust key {index} has missing or unknown fields")
    launcher_id = _require_hex64(entry["launcher_id"], "launcher_id")
    if entry["status"] not in {"active", "revoked"}:
        raise TrustError(f"trust key {index} has an invalid status")
    public_key = _normalize_pem(entry["public_key"])
    if _key_id_from_pem(public_key) != launcher_id:
        raise TrustError(f"trust key {index} fingerprint does not match public key")
    return {
        "launcher_id": launcher_id,
        "public_key": public_key,
        "status": entry["status"],
    }


def _store_mapping(store):
    """Validate and normalize a trust-store mapping."""
    if not isinstance(store, Mapping) or set(store) != TRUST_STORE_FIELDS:
        raise TrustError("trust store has missing or unknown fields")
    version = _require_int(store["version"], "version", 1, TRUST_STORE_VERSION)
    keys = store["keys"]
    if not isinstance(keys, list) or len(keys) > MAX_TRUST_KEYS:
        raise TrustError("trust store keys must be a bounded list")
    normalized = [_validate_key_entry(entry, index) for index, entry in enumerate(keys)]
    identifiers = [entry["launcher_id"] for entry in normalized]
    if len(set(identifiers)) != len(identifiers):
        raise TrustError("trust store contains duplicate launcher IDs")
    normalized.sort(key=lambda entry: entry["launcher_id"])
    return {"version": version, "keys": normalized}


def load_trust_store(path):
    """Load and validate one bounded canonical owner-only trust store."""
    source = _path(path, "trust store path")
    raw = _read_regular_file(source, "trust store", maximum=MAX_TRUST_STORE_BYTES)
    parsed = _decode_json(raw, "trust store")
    normalized = _store_mapping(parsed)
    if _canonical_json(normalized) + b"\n" != raw:
        raise TrustError("trust store is not canonical")
    return normalized


def _store_for_update(path):
    """Load an existing store or return an empty version-one store."""
    if os.path.lexists(path):
        return load_trust_store(path)
    return {"version": TRUST_STORE_VERSION, "keys": []}


def _read_public_key_input(public_key_path):
    """Read and normalize one user-supplied Ed25519 public-key file."""
    source = _path(public_key_path, "public key path")
    raw = _read_regular_file(
        source, "public key", maximum=MAX_PUBLIC_KEY_BYTES, exact_mode=False
    )
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise TrustError("public key must be ASCII PEM") from error
    return _normalize_pem(text)


def enroll_public_key(store_path, public_key_path, *, replace=False):
    """Enroll or rotate one Ed25519 public key and return its launcher ID."""
    destination = _path(store_path, "trust store path")
    if type(replace) is not bool:
        raise TypeError("replace must be a bool")
    public_key = _read_public_key_input(public_key_path)
    launcher_id = _key_id_from_pem(public_key)
    store = _store_for_update(destination)
    entries = {entry["launcher_id"]: entry for entry in store["keys"]}
    if launcher_id in entries and not replace:
        raise TrustError("launcher key is already enrolled")
    entries[launcher_id] = {
        "launcher_id": launcher_id,
        "public_key": public_key,
        "status": "active",
    }
    updated = _store_mapping({"version": TRUST_STORE_VERSION, "keys": list(entries.values())})
    _atomic_write(destination, _canonical_json(updated) + b"\n", "trust store")
    return launcher_id


def revoke_trusted_key(store_path, launcher_id):
    """Mark an enrolled launcher key revoked and return the updated store."""
    destination = _path(store_path, "trust store path")
    _require_hex64(launcher_id, "launcher_id")
    store = load_trust_store(destination)
    entries = {entry["launcher_id"]: entry for entry in store["keys"]}
    if launcher_id not in entries:
        raise TrustError("launcher key is not enrolled")
    entries[launcher_id] = {**entries[launcher_id], "status": "revoked"}
    updated = _store_mapping({"version": TRUST_STORE_VERSION, "keys": list(entries.values())})
    _atomic_write(destination, _canonical_json(updated) + b"\n", "trust store")
    return updated


def _materialize_public_key(public_key, directory):
    """Write one validated PEM into a private temporary file for OpenSSL."""
    path = Path(directory) / "trusted-public.pem"
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, public_key.encode("ascii"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path


def _find_key(store, launcher_id, *, allow_revoked=False):
    """Resolve one enrolled public key or fail closed."""
    for entry in store["keys"]:
        if entry["launcher_id"] == launcher_id:
            if entry["status"] != "active" and not allow_revoked:
                raise TrustError("launcher key is revoked")
            return entry["public_key"]
    raise TrustError("launcher key is not enrolled")


def require_active_public_key(store_path, launcher_id):
    """Require an enrolled, non-revoked Ed25519 key and return its PEM text."""
    _require_hex64(launcher_id, "launcher_id")
    store = load_trust_store(_path(store_path, "trust store path"))
    return _find_key(store, launcher_id)


@contextmanager
def materialized_trusted_key(store_path, launcher_id, *, allow_revoked=False):
    """Yield a temporary owner-only public-key file for OpenSSL verification."""
    _require_hex64(launcher_id, "launcher_id")
    store = load_trust_store(_path(store_path, "trust store path"))
    public_key = _find_key(store, launcher_id, allow_revoked=allow_revoked)
    with tempfile.TemporaryDirectory(prefix="nerfs-trust-verify-") as directory:
        yield _materialize_public_key(public_key, directory)


def consume_challenge(path, expected=None):
    """Consume one live challenge file exactly once, optionally matching it."""
    source = _path(path, "challenge path")
    loaded = load_challenge(source)
    if expected is not None:
        if not isinstance(expected, OriginChallenge):
            raise TypeError("expected challenge must be an OriginChallenge")
        _validate_challenge(expected)
        if loaded != expected:
            raise TrustError("challenge file changed before consumption")
    try:
        source.unlink()
    except FileNotFoundError as error:
        raise TrustError("challenge was already consumed") from error
    except OSError as error:
        raise TrustError("challenge could not be consumed") from error
    return loaded


def discard_challenge(path):
    """Best-effort removal of a failed owner-owned challenge file."""
    source = _path(path, "challenge path")
    try:
        info = os.lstat(source)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise TrustError("challenge could not be inspected") from error
    problem = _owner_file_problem(
        info, "challenge file", maximum=MAX_CHALLENGE_FILE_BYTES, exact_mode=True
    )
    if problem is not None:
        raise TrustError(problem)
    try:
        source.unlink()
    except OSError as error:
        raise TrustError("challenge could not be discarded") from error
    return True


def verify_grant_against_store(record, store_path, now_ns, expected_nonce=None,
                               expected_client_uid=None):
    """Verify a signed grant only when its launcher key is actively enrolled."""
    if not isinstance(record, Mapping):
        raise TypeError("signed grant record must be a mapping")
    launcher_id = _require_hex64(record.get("launcher_id"), "launcher_id")
    store = load_trust_store(_path(store_path, "trust store path"))
    public_key = _find_key(store, launcher_id)
    with tempfile.TemporaryDirectory(prefix="nerfs-trust-verify-") as directory:
        key_path = _materialize_public_key(public_key, directory)
        try:
            return origin.verify_grant(
                record, key_path, now_ns,
                expected_nonce=expected_nonce,
                expected_client_uid=expected_client_uid,
            )
        except origin.OriginError as error:
            raise TrustError(str(error)) from error


def verify_grant_for_challenge(record, store_path, challenge, now_ns):
    """Require a live challenge match plus an actively enrolled signed grant."""
    _validate_challenge(challenge)
    now = _require_int(now_ns, "now_ns", 0, MAX_SIGNED_64)
    if not challenge.issued_ns <= now < challenge.expires_ns:
        raise TrustError("origin challenge is expired or not yet valid")
    grant = verify_grant_against_store(
        record, store_path, now,
        expected_nonce=challenge.nonce,
        expected_client_uid=challenge.client_uid,
    )
    if grant.session_id != challenge.session_id:
        raise TrustError("origin grant session_id does not match challenge")
    if grant.issued_ns < challenge.issued_ns:
        raise TrustError("origin grant predates its broker challenge")
    return grant
