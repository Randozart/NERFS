# SPDX-License-Identifier: GPL-2.0-only
"""Verify that the broker publishes sockets only after initialization."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import workspace_broker


class BrokerStartupTests(unittest.TestCase):
    """Keep clients from observing listeners for an unusable broker."""

    def test_initialization_failure_precedes_listener_creation(self):
        """A failure constructing the broker leaves neither socket visible."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o711)
            client = 1 if root.stat().st_uid != 1 else 2
            with (
                patch.object(workspace_broker, "Broker", side_effect=ValueError("test failure")),
                patch.object(workspace_broker, "listener") as listener,
                self.assertRaisesRegex(ValueError, "test failure"),
            ):
                workspace_broker.serve(root, client)
            listener.assert_not_called()
            self.assertFalse((root / "operator.sock").exists())
            self.assertFalse((root / "client.sock").exists())
