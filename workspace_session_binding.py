# SPDX-License-Identifier: GPL-2.0-only
"""Session capability tokens passed through an inherited file descriptor."""

import os
import re
import secrets
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

TOKEN_ENV = "NERFS_SESSION_TOKEN_FD"
TOKEN_FILE_NAME = "session.token"
TOKEN_BYTES = 32
TOKEN_HEX_LENGTH = TOKEN_BYTES * 2
MAX_FD = 2**31 - 1
_DECIMAL_FD = re.compile(r"0|[1-9][0-9]*")
_HEX_TOKEN = re.compile(r"[0-9a-f]{64}")


def validate_token(token):
    """Require one exact 64-character lowercase hexadecimal bearer token."""
    if not isinstance(token, str) or not _HEX_TOKEN.fullmatch(token):
        raise ValueError("session token must be 64 lowercase hex characters")
    return token


def generate_token():
    """Create one fresh 32-byte session capability token."""
    return secrets.token_hex(TOKEN_BYTES)


def _write_all(descriptor, data):
    """Write every byte without silently accepting short progress."""
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("session token write made no progress")
        view = view[written:]


def _checked_regular_token_file(path, label):
    """Require a regular non-symlink file owned by the current operator."""
    try:
        info = os.lstat(path)
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError(f"{label} must be an owner-owned regular file")
    if stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != TOKEN_HEX_LENGTH:
        raise ValueError(f"{label} must be mode 0600 with a 64-byte token")
    return info


def save_token_file(path, token):
    """Atomically persist one owner-only session token file."""
    validate_token(token)
    destination = Path(path)
    if not destination.parent.is_dir():
        raise ValueError("session token parent directory is missing")
    if os.path.lexists(destination):
        _checked_regular_token_file(destination, "session token")
    descriptor = None
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=".nerfs-session-token-", dir=str(destination.parent)
        )
        temporary = Path(name)
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, token.encode("ascii"))
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, destination)
        temporary = None
        return destination
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _decode_token(raw, label):
    """Decode exact token bytes and enforce the lowercase hexadecimal contract."""
    if len(raw) != TOKEN_HEX_LENGTH:
        raise ValueError(f"{label} is truncated or overlong")
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError(f"{label} is not ASCII") from error
    return validate_token(token)


def load_token_file(path):
    """Read and validate one owner-only session capability file."""
    source = Path(path)
    _checked_regular_token_file(source, "session token")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as error:
        raise ValueError("session token file is unavailable") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size != TOKEN_HEX_LENGTH:
            raise ValueError("session token file is invalid")
        raw = os.read(descriptor, TOKEN_HEX_LENGTH + 1)
    finally:
        os.close(descriptor)
    return _decode_token(raw, "session token file")


def create_token_memfd(token):
    """Create a sealed-length memfd containing one session token from offset 0."""
    validate_token(token)
    create = getattr(os, "memfd_create", None)
    if create is None:
        raise RuntimeError("memfd_create is unavailable on this platform")
    descriptor = create(
        "nerfs-session-token", getattr(os, "MFD_CLOEXEC", 0)
    )
    try:
        _write_all(descriptor, token.encode("ascii"))
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def token_fd_from_environment(environ=None):
    """Parse NERFS_SESSION_TOKEN_FD strictly, returning None when unset."""
    source = os.environ if environ is None else environ
    if not isinstance(source, Mapping):
        raise TypeError("environment must be a mapping")
    raw = source.get(TOKEN_ENV)
    if raw is None:
        return None
    if not isinstance(raw, str) or not _DECIMAL_FD.fullmatch(raw):
        raise ValueError("session token fd must be a non-negative decimal integer")
    descriptor = int(raw)
    if descriptor > MAX_FD:
        raise ValueError("session token fd is out of range")
    return descriptor


def _token_bytes_from_fd(descriptor):
    """Read bounded bytes from one regular inherited token descriptor."""
    if type(descriptor) is not int or not 0 <= descriptor <= MAX_FD:
        raise ValueError("session token fd is out of range")
    try:
        info = os.fstat(descriptor)
    except OSError as error:
        raise ValueError("session token fd is unavailable") from error
    if not stat.S_ISREG(info.st_mode) or info.st_size != TOKEN_HEX_LENGTH:
        raise ValueError("session token fd must contain exactly one token")
    try:
        return os.pread(descriptor, TOKEN_HEX_LENGTH + 1, 0)
    except OSError as error:
        raise ValueError("session token fd is not readable") from error


def read_token_fd(descriptor):
    """Read exactly one token from an inherited seekable descriptor."""
    raw = _token_bytes_from_fd(descriptor)
    return _decode_token(raw, "session token fd")


def bind_environment(descriptor):
    """Return the one environment entry needed to pass the token fd to a child."""
    if type(descriptor) is not int or not 0 <= descriptor <= MAX_FD:
        raise ValueError("session token fd is out of range")
    return {TOKEN_ENV: str(descriptor)}
