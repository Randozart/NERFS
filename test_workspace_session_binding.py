# SPDX-License-Identifier: GPL-2.0-only
"""Exercise session capability token files, memfds and client binding."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import workspace_client
import workspace_session_binding as binding


class ClientDouble:
    """Capture one client bind exchange without opening a socket."""

    def __init__(self, reply):
        """Store the broker reply and an empty sent-message list."""
        self.reply = reply
        self.sent = []

    def send(self, raw):
        """Decode and record one JSON packet from the client."""
        self.sent.append(json.loads(raw.decode("ascii")))

    def recv(self, limit):
        """Return the configured bounded broker reply."""
        return json.dumps(self.reply).encode("ascii")[:limit]


class SessionBindingFileTests(unittest.TestCase):
    """Validate owner-only token files and inherited descriptor handling."""

    def setUp(self):
        """Create a fresh directory and token per test."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.token = binding.generate_token()

    def test_generate_and_validate_token(self):
        """Generate exact lowercase hex tokens and reject malformed values."""
        self.assertRegex(self.token, r"^[0-9a-f]{64}$")
        self.assertEqual(binding.validate_token(self.token), self.token)
        for value in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, 123):
            with self.subTest(value=value), self.assertRaises(ValueError):
                binding.validate_token(value)

    def test_save_and_load_token_file(self):
        """Persist one owner-only regular file with exact content and no symlink."""
        path = self.root / "session.token"
        binding.save_token_file(path, self.token)
        self.assertEqual(path.read_text(), self.token)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(binding.load_token_file(path), self.token)
        self.assertEqual(binding.save_token_file(path, self.token), path)
        link = self.root / "link.token"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            binding.load_token_file(link)
        with self.assertRaises(ValueError):
            binding.save_token_file(link, self.token)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            binding.load_token_file(path)

    def test_load_rejects_truncated_and_overlong_files(self):
        """Reject token files whose byte length is not exactly 64."""
        short = self.root / "short.token"
        long = self.root / "long.token"
        short.write_text(self.token[:-1])
        short.chmod(0o600)
        long.write_text(self.token + "0")
        long.chmod(0o600)
        for path in (short, long):
            with self.subTest(path=path), self.assertRaises(ValueError):
                binding.load_token_file(path)

    def test_memfd_and_environment_contract(self):
        """Read a token from an inherited memfd and parse the fd environment strictly."""
        descriptor = binding.create_token_memfd(self.token)
        try:
            self.assertEqual(os.fstat(descriptor).st_size, 64)
            self.assertEqual(binding.read_token_fd(descriptor), self.token)
            self.assertEqual(binding.bind_environment(descriptor),
                             {binding.TOKEN_ENV: str(descriptor)})
            self.assertIsNone(binding.token_fd_from_environment({}))
            self.assertEqual(
                binding.token_fd_from_environment({binding.TOKEN_ENV: str(descriptor)}),
                descriptor,
            )
        finally:
            os.close(descriptor)
        for value in ("", "-1", "+1", "01", " 1", "1x", str(2**31)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                binding.token_fd_from_environment({binding.TOKEN_ENV: value})
        for descriptor in (-1, True, "1"):
            with self.subTest(descriptor=descriptor), self.assertRaises(ValueError):
                binding.read_token_fd(descriptor)

    def test_read_token_fd_rejects_pipe_and_bad_contents(self):
        """Reject non-regular descriptors and files with invalid bytes."""
        read_fd, write_fd = os.pipe()
        try:
            with self.assertRaises(ValueError):
                binding.read_token_fd(read_fd)
        finally:
            os.close(read_fd)
            os.close(write_fd)
        path = self.root / "bad.token"
        path.write_text("z" * 64)
        path.chmod(0o600)
        descriptor = os.open(path, os.O_RDONLY)
        try:
            with self.assertRaises(ValueError):
                binding.read_token_fd(descriptor)
        finally:
            os.close(descriptor)

    def test_workspace_client_binds_only_when_environment_is_set(self):
        """Send one bind packet from an inherited token fd and verify the reply."""
        descriptor = binding.create_token_memfd(self.token)
        conn = ClientDouble({"bound": True})
        try:
            with patch.dict(os.environ, binding.bind_environment(descriptor), clear=False):
                workspace_client.bind_connection(conn)
            self.assertEqual(conn.sent, [{"command": "bind", "token": self.token}])
        finally:
            os.close(descriptor)

    def test_workspace_client_legacy_no_bind(self):
        """Do nothing when no session token fd was inherited."""
        conn = ClientDouble({"bound": True})
        with patch.dict(os.environ, {}, clear=True):
            workspace_client.bind_connection(conn)
        self.assertEqual(conn.sent, [])

    def test_workspace_client_rejects_denied_bind(self):
        """Turn a broker bind rejection into a client ValueError."""
        descriptor = binding.create_token_memfd(self.token)
        conn = ClientDouble({"error": "denied"})
        try:
            with (
                patch.dict(os.environ, binding.bind_environment(descriptor), clear=False),
                self.assertRaises(ValueError),
            ):
                workspace_client.bind_connection(conn)
        finally:
            os.close(descriptor)


if __name__ == "__main__":
    unittest.main()
