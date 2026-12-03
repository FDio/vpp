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
from vpp_devices import VppTAPInterface
from vpp_qemu_utils import create_namespace, delete_all_namespaces


class VppTAPInterfaceInNamespace(VppTAPInterface):
    """TAP interface whose host side is in the given network namespace"""

    def __init__(self, test, host_namespace, tap_id=0xFFFFFFFF):
        super().__init__(test, tap_id=tap_id)
        self._host_namespace = host_namespace

    def add_vpp_config(self):
        reply = self._test.vapi.tap_create_v3(
            id=self._tap_id,
            host_namespace_set=True,
            host_namespace=self._host_namespace,
        )
        self.set_sw_if_index(reply.sw_if_index)
        self._test.registry.register(self, self.test.logger)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestTapTrace(VppTestCase):
    """TAP packet trace"""

    def setUp(self):
        super().setUp()

        self.ns_history_file = (
            f"{config.tmp_dir}/vpp-unittest-{self.__class__.__name__}/history_ns.txt"
        )
        self.host_ns = create_namespace(self.ns_history_file, prefix="vpp_tap_trace")

        self.create_pg_interfaces(range(1))
        self.pg0.admin_up()
        self.pg0.config_ip4()
        self.pg0.resolve_arp()

        self.tap0 = VppTAPInterfaceInNamespace(self, self.host_ns, tap_id=0)
        self.tap0.add_vpp_config()
        self.tap0.admin_up()
        self.tap0.config_ip4()
        self.tap0.configure_ipv4_neighbors()

    def tearDown(self):
        self.tap0.unconfig_ip4()
        self.tap0.admin_down()
        self.pg0.unconfig_ip4()
        self.pg0.admin_down()
        super().tearDown()
        delete_all_namespaces(self.ns_history_file)

    def node_traces(self, trace, node):
        """Return the trace text of the given node, one string per packet"""
        res = []
        for packet in re.split(r"\nPacket \d+\n", trace)[1:]:
            text = None
            for line in packet.splitlines():
                m = re.match(r"^\d{2}:\d{2}:\d{2}:\d+: (\S+)$", line)
                if m:
                    if text is not None:
                        break
                    if m.group(1) == node:
                        text = []
                elif text is not None:
                    text.append(line)
            if text is not None:
                res.append("\n".join(text))
        return res

    def test_tap_tx_trace(self):
        """TAP tx trace"""

        # The pg-input trace marks the packets as traced, so the tap tx
        # function adds a trace record, with a copy of the buffer metadata
        # and of the packet start, to each packet
        n_pkts = 10
        host = self.tap0.remote_hosts[0]
        pkts = [
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=self.pg0.remote_ip4, dst=host.ip4)
            / UDP(sport=1234 + i, dport=4321)
            / Raw(b"\xa5" * 100)
            for i in range(n_pkts)
        ]
        self.pg0.add_stream(pkts)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

        self.assertEqual(self.tap0.get_tx_stats(), n_pkts)

        trace = self.vapi.cli("show trace max %d" % n_pkts)
        tx_traces = self.node_traces(trace, "%s-tx" % self.tap0.name)
        self.assertEqual(len(tx_traces), n_pkts, trace)
        sports = set()
        for t in tx_traces:
            self.assertIn("current data 0, length %d" % len(pkts[0]), t)
            self.assertIn("IP4: %s -> %s" % (self.tap0.local_mac, host.mac), t)
            self.assertIn("UDP: %s -> %s" % (self.pg0.remote_ip4, host.ip4), t)
            m = re.search(r"UDP: (\d+) -> 4321", t)
            self.assertIsNotNone(m, t)
            sports.add(int(m.group(1)))
        self.assertEqual(sports, set(range(1234, 1234 + n_pkts)))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
