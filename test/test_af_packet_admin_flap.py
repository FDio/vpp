#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0

"""af_packet: RX packets queued across an admin down/up cycle are dropped.

While an af_packet interface is admin down VPP does not read its RX ring.
Packets the kernel queued in the ring before the host link went down must
not be delivered when the interface comes back up; packets received after
the admin up must be forwarded.

Topology (L2 cross-connect, everything in the test's network namespace):

    scapy --> peer veth ==== vpp veth --> host-<vpp veth> --xconnect--> pg0

Packets queued "while admin down" are injected by bringing the VPP side of
the veth up behind VPP's back (VPP admin state stays down, so VPP does not
read the ring), then taking it down again before the admin up.
"""

import os
import random
import re
import string
import subprocess
import time
import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sendrecv import sendp

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_papi import VppEnum

PKT_LEN = 1400
STALE_PKT = "dropped packet queued before admin down"
STALE_BLK = "dropped block handed over after admin up"


def _run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
@unittest.skipIf(os.geteuid() != 0, "requires root (veth + AF_PACKET)")
class TestAfPacketAdminFlap(VppTestCase):
    """af_packet RX ring purge across admin down/up"""

    @classmethod
    def setUpClass(cls):
        super(TestAfPacketAdminFlap, cls).setUpClass()
        cls.create_pg_interfaces(range(1))
        for i in cls.pg_interfaces:
            i.admin_up()

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.admin_down()
        super(TestAfPacketAdminFlap, cls).tearDownClass()

    def setUp(self):
        super(TestAfPacketAdminFlap, self).setUp()
        # error counters are per VPP instance, shared by all tests of the class
        self.vapi.cli("clear errors")
        sfx = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
        self.vpp_veth = "vafp" + sfx
        self.peer_veth = "pafp" + sfx
        _run(
            "ip",
            "link",
            "add",
            "name",
            self.vpp_veth,
            "type",
            "veth",
            "peer",
            "name",
            self.peer_veth,
        )
        # no IPv6 MLD/DAD/RS noise in the ring or in the capture
        for ifname in (self.vpp_veth, self.peer_veth):
            _run("sysctl", "-qw", f"net.ipv6.conf.{ifname}.disable_ipv6=1")
        _run("ip", "link", "set", "dev", self.peer_veth, "up")
        self.sw_if_index = None

    def tearDown(self):
        if self.sw_if_index is not None:
            # put pg0 back to L3 before the next test cross-connects it again
            self.vapi.sw_interface_set_l2_xconnect(
                rx_sw_if_index=self.pg0.sw_if_index,
                tx_sw_if_index=self.sw_if_index,
                enable=0,
            )
            self.vapi.cli(f"delete host-interface name {self.vpp_veth}")
        subprocess.run(["ip", "link", "del", "dev", self.vpp_veth], capture_output=True)
        super(TestAfPacketAdminFlap, self).tearDown()

    # ---------------------------------------------------------------- helpers

    def create_host_if(self, extra=""):
        out = self.vapi.cli(f"create host-interface name {self.vpp_veth} {extra}")
        name = out.strip()
        self.assertEqual(name, f"host-{self.vpp_veth}", out)
        self.sw_if_index = self.vapi.sw_interface_dump(
            name_filter_valid=True, name_filter=name
        )[0].sw_if_index
        # both directions, so that pg0 is in L2 mode as well
        for rx, tx in (
            (self.sw_if_index, self.pg0.sw_if_index),
            (self.pg0.sw_if_index, self.sw_if_index),
        ):
            self.vapi.sw_interface_set_l2_xconnect(
                rx_sw_if_index=rx, tx_sw_if_index=tx, enable=1
            )
        self.pg_enable_capture(self.pg_interfaces)

    def set_admin(self, up):
        flags = VppEnum.vl_api_if_status_flags_t.IF_STATUS_API_FLAG_ADMIN_UP
        self.vapi.sw_interface_set_flags(
            sw_if_index=self.sw_if_index, flags=flags if up else 0
        )

    def set_vpp_veth_link(self, up):
        _run("ip", "link", "set", "dev", self.vpp_veth, "up" if up else "down")

    def send(self, tag, count):
        pkts = []
        for seq in range(count):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="10.0.0.1", dst="10.0.0.2")
                / UDP(sport=1234, dport=5678)
                / Raw(f"{tag}-{seq:05d}-".encode())
            )
            p = p / Raw(b"x" * (PKT_LEN - len(p)))
            pkts.append(p)
        sendp(pkts, iface=self.peer_veth, verbose=False)

    def captured(self, settle):
        """Return {tag: [seq, ...]} of everything forwarded to pg0 so far."""
        time.sleep(settle)
        cap = self.pg0._get_capture(filter_out_fn=None)
        res = {}
        for p in cap.res if cap else []:
            if Raw not in p:
                continue
            m = re.match(rb"(\w+)-(\d{5})-", bytes(p[Raw].load))
            if m:
                res.setdefault(m.group(1).decode(), []).append(int(m.group(2)))
        return res

    def err(self, reason):
        total = 0
        for line in self.vapi.cli("show errors").splitlines():
            m = re.match(r"\s*(\d+)\s+af-packet-input\s+(.*?)\s+\w+\s*$", line)
            if m and m.group(2) == reason:
                total += int(m.group(1))
        return total

    def purged_log(self):
        """Packet counts from the admin-up purge notices for this interface."""
        pat = re.compile(
            rf"{re.escape(self.vpp_veth)}: dropped (\d+) rx packet\(s\) queued"
            r" while admin down"
        )
        return [int(n) for n in pat.findall(self.vapi.cli("show logging"))]

    def queue_while_admin_down(self, tag, count):
        """Admin down, then let the kernel queue `count` packets in the ring
        while VPP is not reading it, then take the host link down again."""
        self.set_admin(False)
        self.set_vpp_veth_link(True)
        self.send(tag, count)
        time.sleep(0.2)
        self.set_vpp_veth_link(False)

    # ------------------------------------------------------------------ tests

    def test_purge_v3(self):
        """V3: packets queued while admin down are not delivered on admin up"""
        self.create_host_if()
        self.set_admin(True)
        self.send("PRE", 3)
        self.assertEqual(self.captured(0.5).get("PRE"), list(range(3)))

        # default 1 ms retire timeout: the queued packets are in user owned
        # blocks by the time of the admin up, i.e. dropped by the purge itself
        self.queue_while_admin_down("OLD", 10)
        self.set_admin(True)
        self.send("NEW", 10)

        seen = self.captured(0.5)
        self.assertNotIn("OLD", seen, "packets queued while admin down leaked")
        self.assertEqual(seen.get("NEW"), list(range(10)))
        # dropped by the purge (logged), not by the late-handoff path
        self.assertEqual(self.purged_log(), [10])
        self.assertEqual(self.err(STALE_PKT), 0)
        self.assertEqual(self.err(STALE_BLK), 0)

    def test_purge_v2(self):
        """V2: packets queued while admin down are not delivered on admin up"""
        self.create_host_if("v2")
        self.set_admin(True)
        self.send("PRE", 3)
        self.assertEqual(self.captured(0.5).get("PRE"), list(range(3)))

        self.queue_while_admin_down("OLD", 10)
        self.set_admin(True)
        self.send("NEW", 10)

        seen = self.captured(0.5)
        self.assertNotIn("OLD", seen, "packets queued while admin down leaked")
        self.assertEqual(seen.get("NEW"), list(range(10)))
        self.assertEqual(self.purged_log(), [10])


class TestAfPacketRxPurgeUnit(VppTestCase):
    """af_packet RX ring purge unit tests (fake ring)"""

    extra_vpp_plugin_config = [
        "plugin",
        "af_packet_unittest_plugin.so",
        "{",
        "enable",
        "}",
    ]

    def test_rx_purge_unit(self):
        """purge, and late handoff of a block kernel owned during the purge"""
        r = self.vapi.cli_return_response("test af_packet rx-purge")
        self.assertEqual(r.retval, 0, getattr(r, "reply", ""))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
