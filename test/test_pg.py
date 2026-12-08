#!/usr/bin/env python3

import unittest

from scapy.packet import Raw
from scapy.utils import wrpcap
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.inet6 import IPv6

from framework import VppTestCase
from vpp_ip_route import VppIpMRoute, VppMRoutePath
from vpp_papi import VppEnum
from asfframework import VppTestRunner


class TestPg(VppTestCase):
    """PG Test Case"""

    def __init__(self, *args):
        VppTestCase.__init__(self, *args)

    @classmethod
    def setUpClass(self):
        super(TestPg, self).setUpClass()

    @classmethod
    def tearDownClass(self):
        super(TestPg, self).tearDownClass()

    def setUp(self):
        super(TestPg, self).setUp()
        # create pg interfaces

        # ethernet
        self.create_pg_interfaces(range(0, 1))
        # ip4-tun
        self.pg_interfaces += self.create_pg_ip4_interfaces(range(1, 2))
        # ip6-tun
        self.pg_interfaces += self.create_pg_ip6_interfaces(range(2, 3))
        # ethernet with checksum offload
        self.pg_interfaces += self.create_pg_interfaces(range(3, 4), 1)
        # ethernet with gso offload
        self.pg_interfaces += self.create_pg_interfaces(range(4, 5), 0, 1, 1458)

        for i in self.pg_interfaces:
            i.admin_up()

        for i in [self.pg0, self.pg1, self.pg3, self.pg4]:
            i.config_ip4()

        for i in [self.pg0, self.pg2]:
            i.config_ip6()

        self.pg0.resolve_arp()
        self.pg3.resolve_arp()
        self.pg4.resolve_arp()
        self.pg0.resolve_ndp()

    def tearDown(self):
        super(TestPg, self).tearDown()
        for i in [self.pg0, self.pg1, self.pg3, self.pg4]:
            i.unconfig_ip4()
        for i in [self.pg0, self.pg2]:
            i.unconfig_ip6()
        for i in self.pg_interfaces:
            i.admin_down()

    def test_pg_tun(self):
        """IP[46] Tunnel Mode PG"""

        #
        # test that we can send and receive IP encap'd packets on the
        # tun interfaces
        #
        N_PKTS = 31

        # v4 tun to ethernet
        p = (
            IP(src=self.pg1.remote_ip4, dst=self.pg0.remote_ip4)
            / UDP(sport=1234, dport=1234)
            / Raw("0" * 48)
        )

        rxs = self.send_and_expect(self.pg1, p * N_PKTS, self.pg0)
        for rx in rxs:
            self.assertEqual(rx[Ether].dst, self.pg0.remote_mac)
            self.assertEqual(rx[IP].dst, self.pg0.remote_ip4)

        # v6 tun to ethernet
        p = (
            IPv6(src=self.pg2.remote_ip6, dst=self.pg0.remote_ip6)
            / UDP(sport=1234, dport=1234)
            / Raw("0" * 48)
        )

        rxs = self.send_and_expect(self.pg2, p * N_PKTS, self.pg0)
        for rx in rxs:
            self.assertEqual(rx[Ether].dst, self.pg0.remote_mac)
            self.assertEqual(rx[IPv6].dst, self.pg0.remote_ip6)

        # eth to v4 tun
        p = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=1234)
            / Raw("0" * 48)
        )

        rxs = self.send_and_expect(self.pg0, p * N_PKTS, self.pg1)
        for rx in rxs:
            rx = IP(bytes(rx))
            self.assertFalse(rx.haslayer(Ether))
            self.assertEqual(rx[IP].dst, self.pg1.remote_ip4)

        # eth to v6 tun
        p = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IPv6(src=self.pg0.remote_ip6, dst=self.pg2.remote_ip6)
            / UDP(sport=1234, dport=1234)
            / Raw("0" * 48)
        )

        rxs = self.send_and_expect(self.pg0, p * N_PKTS, self.pg2)
        for rx in rxs:
            rx = IPv6(bytes(rx))
            self.assertFalse(rx.haslayer(Ether))
            self.assertEqual(rx[IPv6].dst, self.pg2.remote_ip6)

    def test_pg_offload(self):
        """PG Interface Offload"""

        N_PKTS = 31

        p03 = (
            Ether(dst=self.pg3.local_mac, src=self.pg3.remote_mac)
            / IP(src=self.pg3.remote_ip4, dst=self.pg0.remote_ip4)
            / UDP(sport=1234, dport=1234, chksum=0)
            / Raw("0" * 48)
        )

        rxs = self.send_and_expect(self.pg3, p03 * N_PKTS, self.pg0)
        for rx in rxs:
            self.assertEqual(rx[Ether].src, self.pg0.local_mac)
            self.assertEqual(rx[Ether].dst, self.pg0.remote_mac)
            self.assert_ip_checksum_valid(rx)
            self.assert_udp_checksum_valid(rx, ignore_zero_checksum=False)
            self.assertEqual(rx[IP].dst, self.pg0.remote_ip4)

        p04 = (
            Ether(dst=self.pg4.local_mac, src=self.pg4.remote_mac)
            / IP(src=self.pg4.remote_ip4, dst=self.pg3.remote_ip4, flags="DF")
            / TCP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 65200)
        )

        rxs = self.send_and_expect(self.pg4, p04 * N_PKTS, self.pg3)
        for rx in rxs:
            self.assertEqual(rx[Ether].src, self.pg3.local_mac)
            self.assertEqual(rx[Ether].dst, self.pg3.remote_mac)
            self.assertEqual(rx[IP].dst, self.pg3.remote_ip4)

        r = self.vapi.cli_return_response("show errors")
        self.assertTrue(r.retval == 0)
        self.assertTrue(hasattr(r, "reply"))
        rv = r.reply
        outcome = rv.find(
            "31               pg3-tx              gso disabled on itf  -- gso packet    error"
        )
        self.assertNotEqual(outcome, -1)


class TestPgDelete(VppTestCase):
    """PG Interface Delete"""

    def test_pg_delete(self):
        """the streams go with the interface, the others still work"""
        data = (
            "data { IP4: 1.2.3 -> 4.5.6 UDP: 1.1.1.1 -> 2.2.2.2 "
            "UDP: 1234 -> 1234 incrementing 30 }"
        )
        for i in (10, 11):
            self.vapi.cli(f"create packet-generator interface pg{i}")
            self.vapi.cli(
                f"packet-generator new name s{i} source pg{i} limit 5 "
                f"node ethernet-input {data}"
            )

        self.vapi.cli("delete packet-generator interface pg10")
        out = self.vapi.cli("show packet-generator")
        self.assertNotIn("s10", out)
        self.assertIn("s11", out)

        self.vapi.cli("packet-generator enable-stream s11")
        self.virtual_sleep(0.1)
        self.assertRegex(self.vapi.cli("show interface pg11"), r"rx packets\s+5")

    def test_pg_stream_rx_interface(self):
        """a stream which is received on an interface which is not pg"""
        lo = self.vapi.create_loopback()
        for i in (12, 13):
            self.vapi.cli(f"create packet-generator interface pg{i}")
        self.vapi.cli("delete packet-generator interface pg12")
        self.vapi.cli(
            "packet-generator new name s13 source pg13 limit 5 "
            "interface loop0 node ethernet-input "
            "data { hex 0x000102030405060708090a0b0c0d }"
        )
        self.vapi.cli("packet-generator enable-stream s13")
        self.virtual_sleep(0.1)
        self.assertRegex(self.vapi.cli("show packet-generator"), r"s13\s+\S+\s+5")


class TestPgPcapSource(VppTestCase):
    """PG Pcap Stream Source"""

    def test_pg_pcap_source_ip4(self):
        """a pcap stream from an ip4 interface goes to ip4-input"""
        # the pool index of pg1 is 0 and the one of pg0 is 1
        self.vapi.cli("create packet-generator interface pg1 mode ip4")
        self.vapi.cli("create packet-generator interface pg0")
        pcap = f"{self.tempdir}/ip4.pcap"
        wrpcap(pcap, IP(src="1.1.1.1", dst="2.2.2.2") / UDP() / Raw(b"\xa5" * 32))
        self.vapi.cli(f"packet-generator new name s1 pcap {pcap} source pg1")
        self.vapi.cli("trace add pg-input 1")
        self.vapi.cli("packet-generator enable-stream s1")
        self.virtual_sleep(0.1)
        self.assertIn("next_node ip4-input", self.vapi.cli("show trace"))


class TestPgMacFilter(VppTestCase):
    """PG MAC Filter"""

    def setUp(self):
        super().setUp()
        self.create_pg_interfaces(range(3))
        for i in self.pg_interfaces:
            i.admin_up()
        self.vapi.cli("packet-generator mac-filter pg0 on")

    def tearDown(self):
        self.vapi.cli("packet-generator mac-filter pg0 off")
        for i in self.pg_interfaces:
            i.admin_down()
        super().tearDown()

    def l2_pkt(self, dst):
        return (
            Ether(dst=dst, src=self.pg0.remote_mac)
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 64)
        )

    def test_pg_mac_filter_l2(self):
        """unicast and broadcast pass, a group nobody joined does not"""
        for i in (self.pg0, self.pg1):
            self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=i.sw_if_index, bd_id=1)
        for dst in ("02:00:00:00:00:99", "ff:ff:ff:ff:ff:ff"):
            self.send_and_expect(self.pg0, self.l2_pkt(dst) * 5, self.pg1)
        self.send_and_assert_no_replies(
            self.pg0, self.l2_pkt("01:00:5e:01:01:09") * 5, remark="filtered"
        )
        for i in (self.pg0, self.pg1):
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=1, enable=0
            )

    def test_pg_mac_filter_joined(self):
        """the group of an mroute accepted on the interface passes"""
        for i in (self.pg0, self.pg1):
            i.config_ip4()
        route = VppIpMRoute(
            self,
            "0.0.0.0",
            "232.1.1.1",
            32,
            VppEnum.vl_api_mfib_entry_flags_t.MFIB_API_ENTRY_FLAG_NONE,
            [
                VppMRoutePath(
                    self.pg0.sw_if_index,
                    VppEnum.vl_api_mfib_itf_flags_t.MFIB_API_ITF_FLAG_ACCEPT,
                ),
                VppMRoutePath(
                    self.pg1.sw_if_index,
                    VppEnum.vl_api_mfib_itf_flags_t.MFIB_API_ITF_FLAG_FORWARD,
                ),
            ],
        )
        route.add_vpp_config()
        p = (
            Ether(dst="01:00:5e:01:01:01", src=self.pg0.remote_mac)
            / IP(src="1.1.1.1", dst="232.1.1.1")
            / UDP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 64)
        )
        self.send_and_expect(self.pg0, p * 5, self.pg1)
        route.remove_vpp_config()
        for i in (self.pg0, self.pg1):
            i.unconfig_ip4()

    def test_pg_mac_filter_not_pg(self):
        """the filter is only for pg interfaces"""
        lo = self.vapi.create_loopback()
        r = self.vapi.cli_return_response("packet-generator mac-filter loop0 on")
        self.assertNotEqual(r.retval, 0)


class TestPgApi(VppTestCase):
    """PG API"""

    def test_pg_create_bad_mode(self):
        """an unknown mode is rejected"""
        for create in (
            self.vapi.pg_create_interface_v2,
            self.vapi.pg_create_interface_v3,
        ):
            with self.vapi.assert_negative_api_retval():
                create(interface_id=20, mode=5)
        self.assertNotIn("pg20", self.vapi.cli("show interface"))

    def test_pg_enable_unknown_stream(self):
        """enabling an unknown stream fails and enables no other"""
        self.vapi.cli("create packet-generator interface pg21")
        self.vapi.cli(
            "packet-generator new name s21 source pg21 limit 5 "
            "node ethernet-input data { hex 0x000102030405060708090a0b0c0d }"
        )
        with self.vapi.assert_negative_api_retval():
            self.vapi.pg_enable_disable(is_enabled=1, stream_name="nosuch")
        self.assertRegex(self.vapi.cli("show packet-generator"), r"s21\s+No")
        self.vapi.cli("packet-generator delete s21")

    def test_pg_create_no_id(self):
        """creating an interface needs its pg<id>"""
        for cmd in ("", " mode ip4"):
            r = self.vapi.cli_return_response("create packet-generator interface" + cmd)
            self.assertNotEqual(r.retval, 0)

    def test_pg_stream_no_worker(self):
        """a stream on a worker which does not exist is refused"""
        r = self.vapi.cli_return_response(
            "packet-generator new name s22 limit 1 worker 5 node ethernet-input "
            "data { hex 0x000102030405060708090a0b0c0d }"
        )
        self.assertNotEqual(r.retval, 0)
        self.assertNotIn("s22", self.vapi.cli("show packet-generator"))

    def test_pg_coalesce_not_pg(self):
        """coalesce is rejected on an interface which is not pg"""
        lo = self.vapi.create_loopback()
        with self.vapi.assert_negative_api_retval():
            self.vapi.pg_interface_enable_disable_coalesce(
                sw_if_index=lo.sw_if_index, coalesce_enabled=1
            )


class TestPgCli(VppTestCase):
    """PG CLI"""

    data = "data { hex 0x000102030405060708090a0b0c0d }"

    def test_pg_cli_new_lines(self):
        """a stream in braces can span lines"""
        self.vapi.cli(
            "packet-generator new {\n"
            "  name s30\n"
            "  limit 5\n"
            "  node ethernet-input\n"
            f"  {self.data}\n"
            "}\n"
        )
        self.assertRegex(self.vapi.cli("show packet-generator"), r"s30.*limit 5")
        self.vapi.cli("packet-generator delete s30")

    def test_pg_cli_configure(self):
        """configure changes the parameters of a stream"""
        self.vapi.cli(f"packet-generator new name s31 node ethernet-input {self.data}")
        self.vapi.cli("packet-generator configure s31 limit 7 rate 1e3 size 70+80")
        self.assertRegex(
            self.vapi.cli("show packet-generator"),
            r"s31.*limit 7, rate 1.00e3 pps, size 70\+80",
        )
        for cmd in ("s31 size 80", "s31 size 90-80", "nosuch limit 1"):
            r = self.vapi.cli_return_response("packet-generator configure " + cmd)
            self.assertNotEqual(r.retval, 0)
        self.vapi.cli("packet-generator delete s31")

    def test_pg_cli_interface(self):
        """interfaces are created, shown and deleted"""
        self.vapi.cli(
            "create packet-generator interface pg32 hw-addr 02:00:00:00:00:32 "
            "gso-enabled gso-size 1000"
        )
        out = self.vapi.cli("show packet-generator interface pg32")
        self.assertIn("hw-addr: 02:00:00:00:00:32", out)
        self.assertIn("gso_size: 1000", out)
        for cmd in ("pg33 gso-enabled", "foo"):
            r = self.vapi.cli_return_response(
                "create packet-generator interface " + cmd
            )
            self.assertNotEqual(r.retval, 0)
        self.vapi.cli("delete packet-generator interface pg32")
        self.assertNotIn("pg32", self.vapi.cli("show interface"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
