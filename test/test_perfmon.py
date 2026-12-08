#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion
"""perfmon tests which do not need access to the performance counters"""

import json
import unittest

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_yaml_testcase import VppYamlBadConfigTestCase


@unittest.skipIf(
    "perfmon" in config.excluded_plugins, "Exclude tests requiring perfmon plugin"
)
class TestPerfmonShow(VppTestCase):
    """the show commands of perfmon, with the linux source of every CPU"""

    def test_show_bundle(self):
        """the bundles as text, as details and as JSON"""
        out = self.vapi.cli("show perfmon bundle")
        self.assertRegex(out, r"context-switches\s+thread\s+linux")

        out = self.vapi.cli("show perfmon bundle context-switches verbose")
        for s in (
            "context-switches",
            "source",
            "types",
            "events",
            "context-switches 0x3",
        ):
            self.assertIn(s, out)

        rows = json.loads(self.vapi.cli("show perfmon bundle | json"))
        row = [r for r in rows if r["name"] == "context-switches"][0]
        self.assertEqual(row["types"], "thread")
        self.assertEqual(row["source"], "linux")

    def test_show_source(self):
        """the sources as text and as JSON, the active bundle before a start"""
        out = self.vapi.cli("show perfmon source linux")
        self.assertIn("page-faults-minor", out)

        rows = json.loads(self.vapi.cli("show perfmon source | json"))
        self.assertIn(
            {"name": "linux", "events": 3},
            [{k: r[k] for k in ("name", "events")} for r in rows],
        )

        self.assertIn("no active bundle", self.vapi.cli("show perfmon active-bundle"))


@unittest.skipIf(
    "perfmon" in config.excluded_plugins, "Exclude tests requiring perfmon plugin"
)
class TestPerfmonYamlConfigErrors(VppYamlBadConfigTestCase):
    """the errors of the perfmon section of a YAML config"""

    def test_yaml_config_errors(self):
        """bundles which do not exist, types which do not fit"""
        cases = [
            ("perfmon: { bundle: nosuch }\n", b"nosuch is not a bundle of this CPU"),
            ("perfmon: { type: node }\n", b"type is given without a bundle"),
            (
                "perfmon: { bundle: context-switches, type: node }\n",
                b"bundle context-switches has no type node",
            ),
            (
                "perfmon: { bundle: context-switches, type: bogus }\n",
                b"'bogus' is not one of node, thread, system",
            ),
        ]
        for text, marker in cases:
            out = self.start_until(text, marker, plugins=("perfmon",))
            self.assertIn(marker, out)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
