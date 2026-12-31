# SPDX-License-Identifier: Apache-2.0

"""Unprivileged regression tests for network helper command deadlines."""

from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import mock_open, patch

from filelock import Timeout as FileLockTimeout

from asfframework import CPUInterface, VppTestRunner
from config import config
import vpp_qemu_utils as utils


class TestQemuUtils(CPUInterface, unittest.TestCase):
    """Network helper command deadlines"""

    @classmethod
    def is_tagged_run_solo(cls):
        return False

    @classmethod
    def has_tag(cls, tag):
        return False

    @classmethod
    def get_cores_required(cls):
        return 0

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="vpp-qemu-lock-test-")
        self.addCleanup(directory.cleanup)
        for name, value in (
            ("net_helper_lock_path", str(Path(directory.name) / "helpers.lock")),
            ("net_helper_lock_timeout", 5),
        ):
            setting = patch.object(config, name, value)
            setting.start()
            self.addCleanup(setting.stop)

    def test_network_commands_have_timeout(self):
        """Network operations retain their options and gain a command deadline."""
        with patch.object(utils.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0)
            self.assertTrue(utils.interface_exists("test-ns", "test-if"))
        run.assert_called_once_with(
            ["ip", "netns", "exec", "test-ns", "ip", "link", "show", "dev", "test-if"],
            timeout=utils.NETWORK_COMMAND_TIMEOUT,
            capture_output=True,
        )

    def test_command_timeout_releases_lock(self):
        """A real timed-out child does not prevent the next acquisition."""
        with patch.object(utils, "NETWORK_COMMAND_TIMEOUT", 0.05):
            with self.assertRaisesRegex(
                TimeoutError, "Network helper command timed out"
            ):
                with utils.net_helper_lock():
                    utils._run_network_command(
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        capture_output=True,
                    )
        with patch.object(config, "net_helper_lock_timeout", 0):
            with utils.net_helper_lock():
                pass

    def test_lock_timeout_reports_owner(self):
        """A contended lock identifies the owner without changing the error."""
        with utils.net_helper_lock():
            inode = os.stat(config.net_helper_lock_path)
            device = f"{os.major(inode.st_dev):x}:{os.minor(inode.st_dev):x}"
            owner_record = f"1: FLOCK ADVISORY WRITE 42 {device}:{inode.st_ino} 0 EOF\n"
            for record, expected in ((owner_record, "PID 42"), ("", "unavailable")):
                with self.subTest(owner=expected):
                    locks = mock_open(read_data=record)
                    with (
                        patch.object(utils, "open", locks, create=True),
                        patch.object(config, "net_helper_lock_timeout", 0),
                        self.assertRaises(FileLockTimeout) as error,
                        utils.net_helper_lock(),
                    ):
                        self.fail("unexpected acquisition")
                    self.assertEqual(
                        error.exception.__notes__,
                        [f"Network helper lock owner at timeout: {expected}"],
                    )

    def test_namespace_probe_does_not_hide_timeout(self):
        """A stuck capability probe is an error, not a reason to skip tests."""
        with patch.object(utils.subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired(
                ["ip", "netns", "add", "probe-ns"], utils.NETWORK_COMMAND_TIMEOUT
            )
            with self.assertRaisesRegex(TimeoutError, "ip netns add probe-ns"):
                utils.can_create_namespaces("probe-ns")
        with patch.object(config, "net_helper_lock_timeout", 0):
            with utils.net_helper_lock():
                pass


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
