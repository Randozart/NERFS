# SPDX-License-Identifier: GPL-2.0-only
"""Verify that the broker publishes sockets only after initialization."""

import selectors
import signal
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import workspace_broker


class BrokerStartupTests(unittest.TestCase):
    """Keep clients from observing listeners for an unusable broker."""

    def test_repeated_interrupts_wake_the_selector(self):
        """A shutdown event is queued even before the next select call."""
        previous = signal.getsignal(signal.SIGINT)
        with selectors.DefaultSelector() as selector, workspace_broker.watch_interrupts(selector):
            signal.raise_signal(signal.SIGINT)
            signal.raise_signal(signal.SIGINT)
            self.assertTrue(selector.select(timeout=1))
            self.assertFalse(workspace_broker.process_ready(selector, None))
        self.assertIs(signal.getsignal(signal.SIGINT), previous)

    def test_normal_shutdown_ignores_late_interrupt(self):
        """A delayed duplicate SIGINT cannot terminate finalization."""
        previous = signal.getsignal(signal.SIGINT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o711)
            args = SimpleNamespace(directory=root, operator=False, client_uid=1)
            try:
                with (
                    patch.object(workspace_broker, "broker_arguments", return_value=args),
                    patch.object(workspace_broker, "launch_broker"),
                ):
                    workspace_broker.main()
                self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
            finally:
                signal.signal(signal.SIGINT, previous)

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
