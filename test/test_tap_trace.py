#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rubicon Communications, LLC.
"""TAP interface packet trace tests"""

import re
import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from util import split_trace_by_node
from vpp_devices import VppTAPInterface
from vpp_qemu_utils import create_namespace, delete_all_namespaces


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestTapTrace(VppTestCase):
    """TAP packet trace"""

    def setUp(self):
        super().setUp()

        ns_history_file = (
            f"{config.tmp_dir}/vpp-unittest-{self.__class__.__name__}/history_ns.txt"
        )
        self.addCleanup(delete_all_namespaces, ns_history_file)
        host_ns = create_namespace(ns_history_file, prefix="vpp_tap_trace")

        self.create_pg_interfaces(range(1))
        self.pg0.admin_up()
        self.pg0.config_ip4()
        self.pg0.resolve_arp()

        self.tap0 = VppTAPInterface(self, tap_id=0, host_namespace=host_ns)
        self.tap0.add_vpp_config()
        self.tap0.admin_up()
        self.tap0.config_ip4()
        self.tap0.configure_ipv4_neighbors()

    def tearDown(self):
        try:
            self.tap0.unconfig_ip4()
            self.tap0.admin_down()
            self.pg0.unconfig_ip4()
            self.pg0.admin_down()
        finally:
            super().tearDown()

    def test_tap_tx_trace(self):
        """TAP tx trace"""

        n_pkts = 10
        host = self.tap0.remote_hosts[0]
        pkts = [
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=self.pg0.remote_ip4, dst=host.ip4)
            / UDP(sport=1234 + i, dport=4321)
            / Raw(b"\xa5" * 100)
            for i in range(n_pkts)
        ]
        self.pg_send(self.pg0, pkts)

        self.assertEqual(self.tap0.get_tx_stats(), n_pkts)

        trace = self.vapi.cli("show trace max %d" % n_pkts)
        tx_traces = split_trace_by_node(trace, "%s-tx" % self.tap0.name)
        self.assertEqual(len(tx_traces), n_pkts, trace)
        sports = set()
        for t in tx_traces:
            self.assertRegex(t, r"current data -?\d+, length %d\b" % len(pkts[0]))
            self.assertIn("IP4: %s -> %s" % (self.tap0.local_mac, host.mac), t)
            self.assertIn("UDP: %s -> %s" % (self.pg0.remote_ip4, host.ip4), t)
            m = re.search(r"UDP: (\d+) -> 4321", t)
            self.assertIsNotNone(m, t)
            sports.add(int(m.group(1)))
        self.assertEqual(sports, set(range(1234, 1234 + n_pkts)))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
