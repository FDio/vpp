# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import unittest

from asfframework import VppTestRunner
from config import config
from vpp_yaml_testcase import VppYamlTestCase


@unittest.skipIf(
    "vhost-user" in config.excluded_plugins, "Exclude vhost-user plugin tests"
)
class TestVhostUserYamlConfig(VppYamlTestCase):
    """the interfaces of type vhost-user of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
interfaces:
  vu0:
    type: vhost-user
    vhost-user: { socket: /tmp/yaml-test-vhost.sock, server: true, gso: true }
    ethernet: { address: 02:fe:00:00:00:31 }
    state: up
    ip4: { address: 10.71.0.1/24 }
"""

    def test_yaml_config(self):
        """a server interface with GSO, its name and MAC address"""
        out = self.vapi.cli("show vhost-user vu0")
        self.assertIn("yaml-test-vhost.sock", out)
        self.assertIn("server", out)
        self.assertIn(
            "02:fe:00:00:00:31", self.vapi.cli("show hardware-interfaces vu0")
        )
        for d in self.vapi.sw_interface_dump():
            if d.interface_name == "vu0":
                self.assertTrue(d.flags & 1)
                return
        self.fail("vu0 does not exist")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
