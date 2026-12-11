import socket

import scapy.compat
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.layers.l2 import Ether, GRE
from scapy.packet import Raw
from scapy.data import IP_PROTOS

from framework import VppTestCase
from util import ppp
from vpp_ip_route import VppIpRoute, VppRoutePath
from vpp_ip import INVALID_INDEX
from config import config
import unittest

""" TestLB is a subclass of  VPPTestCase classes.

 TestLB class defines Load Balancer test cases for:
  - IP4 to GRE4 encap on per-port vip case
  - IP4 to GRE6 encap on per-port vip case
  - IP6 to GRE4 encap on per-port vip case
  - IP6 to GRE6 encap on per-port vip case
  - IP4 to L3DSR encap on vip case
  - IP4 to L3DSR encap on per-port vip case
  - IP4 to L3DSR encap on per-port vip with src_ip_sticky case
  - IP4 to NAT4 encap on per-port vip case
  - IP4 to NAT4 encap on per-port vip case, return path
  - IP4 to NAT4 encap on per-port vip case, TCP forward and return path
  - IP6 to NAT6 encap on per-port vip case
  - IP6 to NAT6_NOPORT encap on vip case (UDP, TCP, ICMP6)

 As stated in comments below, GRE has issues with IPv6.
 All test cases involving IPv6 are executed, but
 received packets are not parsed and checked.

"""


@unittest.skipIf("lb" in config.excluded_plugins, "Exclude LB plugin tests")
class TestLB(VppTestCase):
    """Load Balancer Test Case"""

    @classmethod
    def setUpClass(cls):
        super(TestLB, cls).setUpClass()

        cls.ass = range(5)
        cls.packets = range(100)

        try:
            cls.create_pg_interfaces(range(2))
            cls.interfaces = list(cls.pg_interfaces)

            for i in cls.interfaces:
                i.admin_up()
                i.config_ip4()
                i.config_ip6()
                i.disable_ipv6_ra()
                i.resolve_arp()
                i.resolve_ndp()

            dst4 = VppIpRoute(
                cls,
                "10.0.0.0",
                24,
                [VppRoutePath(cls.pg1.remote_ip4, INVALID_INDEX)],
                register=False,
            )
            dst4.add_vpp_config()
            dst6 = VppIpRoute(
                cls,
                "2002::",
                16,
                [VppRoutePath(cls.pg1.remote_ip6, INVALID_INDEX)],
                register=False,
            )
            dst6.add_vpp_config()
            cls.vapi.lb_conf(ip4_src_address="39.40.41.42", ip6_src_address="2004::1")
        except Exception:
            super(TestLB, cls).tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        super(TestLB, cls).tearDownClass()

    def tearDown(self):
        super(TestLB, self).tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show lb vip verbose"))

    def getIPv4Flow(self, id):
        return IP(
            dst="90.0.%u.%u" % (id / 255, id % 255),
            src="40.0.%u.%u" % (id / 255, id % 255),
        ) / UDP(sport=10000 + id, dport=20000)

    def getIPv6Flow(self, id):
        return IPv6(dst="2001::%u" % (id), src="fd00:f00d:ffff::%u" % (id)) / UDP(
            sport=10000 + id, dport=20000
        )

    def generatePackets(self, src_if, isv4):
        self.reset_packet_infos()
        pkts = []
        for pktid in self.packets:
            info = self.create_packet_info(src_if, self.pg1)
            payload = self.info_to_payload(info)
            ip = self.getIPv4Flow(pktid) if isv4 else self.getIPv6Flow(pktid)
            packet = (
                Ether(dst=src_if.local_mac, src=src_if.remote_mac) / ip / Raw(payload)
            )
            self.extend_packet(packet, 128)
            info.data = packet.copy()
            pkts.append(packet)
        return pkts

    def checkInner(self, gre, isv4):
        IPver = IP if isv4 else IPv6
        self.assertEqual(gre.proto, 0x0800 if isv4 else 0x86DD)
        self.assertEqual(gre.flags, 0)
        self.assertEqual(gre.version, 0)
        inner = IPver(scapy.compat.raw(gre.payload))
        payload_info = self.get_info_from_packet(inner)
        self.info = self.packet_infos[payload_info.index]
        self.assertEqual(payload_info.src, self.pg0.sw_if_index)
        self.assertEqual(
            scapy.compat.raw(inner), scapy.compat.raw(self.info.data[IPver])
        )

    def checkCapture(self, encap, isv4, src_ip_sticky=False):
        self.pg0.assert_nothing_captured()
        out = self.pg1.get_capture(len(self.packets))

        load = [0] * len(self.ass)
        sticky_as = {}
        self.info = None
        for p in out:
            try:
                asid = 0
                gre = None
                if encap == "gre4":
                    ip = p[IP]
                    asid = int(ip.dst.split(".")[3])
                    self.assertEqual(ip.version, 4)
                    self.assertEqual(ip.flags, 0)
                    self.assertEqual(ip.src, "39.40.41.42")
                    self.assertEqual(ip.dst, "10.0.0.%u" % asid)
                    self.assertEqual(ip.proto, 47)
                    self.assertEqual(len(ip.options), 0)
                    gre = p[GRE]
                    self.checkInner(gre, isv4)
                elif encap == "gre6":
                    ip = p[IPv6]
                    asid = ip.dst.split(":")
                    asid = asid[len(asid) - 1]
                    asid = 0 if asid == "" else int(asid)
                    self.assertEqual(ip.version, 6)
                    self.assertEqual(ip.tc, 0)
                    self.assertEqual(ip.fl, 0)
                    self.assertEqual(ip.src, "2004::1")
                    self.assertEqual(
                        socket.inet_pton(socket.AF_INET6, ip.dst),
                        socket.inet_pton(socket.AF_INET6, "2002::%u" % asid),
                    )
                    self.assertEqual(ip.nh, 47)
                    # self.assertEqual(len(ip.options), 0)
                    gre = GRE(scapy.compat.raw(p[IPv6].payload))
                    self.checkInner(gre, isv4)
                elif encap == "l3dsr":
                    ip = p[IP]
                    asid = int(ip.dst.split(".")[3])
                    self.assertEqual(ip.version, 4)
                    self.assertEqual(ip.flags, 0)
                    self.assertEqual(ip.dst, "10.0.0.%u" % asid)
                    self.assertEqual(ip.tos, 0x1C)
                    self.assertEqual(len(ip.options), 0)
                    self.assert_ip_checksum_valid(p)
                    if ip.proto == IP_PROTOS.tcp:
                        self.assert_tcp_checksum_valid(p)
                    elif ip.proto == IP_PROTOS.udp:
                        self.assert_udp_checksum_valid(p)
                elif encap == "nat4":
                    ip = p[IP]
                    asid = int(ip.dst.split(".")[3])
                    self.assertEqual(ip.version, 4)
                    self.assertEqual(ip.flags, 0)
                    self.assertEqual(ip.dst, "10.0.0.%u" % asid)
                    self.assertEqual(ip.proto, 17)
                    self.assertEqual(len(ip.options), 0)
                    udp = p[UDP]
                    self.assertEqual(udp.dport, 3307)
                    self.assert_ip_checksum_valid(p)
                    self.assert_udp_checksum_valid(p)
                elif encap == "nat6":
                    ip = p[IPv6]
                    asid = ip.dst.split(":")
                    asid = asid[len(asid) - 1]
                    asid = 0 if asid == "" else int(asid)
                    self.assertEqual(ip.version, 6)
                    self.assertEqual(ip.tc, 0)
                    self.assertEqual(ip.fl, 0)
                    self.assertEqual(
                        socket.inet_pton(socket.AF_INET6, ip.dst),
                        socket.inet_pton(socket.AF_INET6, "2002::%u" % asid),
                    )
                    self.assertEqual(ip.nh, 17)
                    self.assertGreaterEqual(ip.hlim, 63)
                    udp = UDP(scapy.compat.raw(p[IPv6].payload))
                    self.assertEqual(udp.dport, 3307)
                elif encap == "nat6-noport":
                    ip = p[IPv6]
                    asid = ip.dst.split(":")
                    asid = asid[len(asid) - 1]
                    asid = 0 if asid == "" else int(asid)
                    self.assertEqual(ip.version, 6)
                    self.assertEqual(ip.tc, 0)
                    self.assertEqual(ip.fl, 0)
                    self.assertEqual(
                        socket.inet_pton(socket.AF_INET6, ip.dst),
                        socket.inet_pton(socket.AF_INET6, "2002::%u" % asid),
                    )
                    self.assertEqual(ip.nh, 17)
                    self.assertGreaterEqual(ip.hlim, 63)
                    udp = p[UDP]
                    # Unlike NAT6, NAT6_NOPORT leaves the destination port
                    # (and everything past it) untouched.
                    self.assertEqual(udp.dport, 20000)
                    self.assert_udp_checksum_valid(p)
                load[asid] += 1

                # In case of source ip sticky, check that packets with same
                # src_ip are routed to same as.
                if src_ip_sticky and sticky_as.get(ip.src, asid) != asid:
                    raise Exception("Packets with same src_ip are routed to another as")
                sticky_as[ip.src] = asid

            except:
                self.logger.error(ppp("Unexpected or invalid packet:", p))
                raise

        # This is just to roughly check that the balancing algorithm
        # is not completely biased.
        for asid in self.ass:
            if load[asid] < int(len(self.packets) / (len(self.ass) * 2)):
                self.logger.error(
                    "ASS is not balanced: load[%d] = %d" % (asid, load[asid])
                )
                raise Exception("Load Balancer algorithm is biased")

    def test_lb_conf_get(self):
        """Load Balancer lb_conf_get binary API"""
        reply = self.vapi.lb_conf_get()
        self.assertEqual(str(reply.ip4_src_address), "39.40.41.42")
        self.assertEqual(str(reply.ip6_src_address), "2004::1")
        self.assertEqual(
            reply.sticky_buckets_per_core, 1024
        )  # LB_DEFAULT_PER_CPU_STICKY_BUCKETS
        self.assertEqual(reply.flow_timeout, 40)  # LB_DEFAULT_FLOW_TIMEOUT

    def test_lb_as_set_weight(self):
        """Load Balancer lb_as_set_weight via binary API"""
        vip = "192.0.2.0/24"
        ass = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        try:
            self.vapi.cli("lb vip %s encap gre4" % vip)
            for a in ass:
                self.vapi.cli("lb as %s %s" % (vip, a))

            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.1"].num_buckets, 256)
            self.assertEqual(v2["10.0.0.2"].num_buckets, 256)
            self.assertEqual(v2["10.0.0.3"].num_buckets, 256)
            self.assertEqual(v2["10.0.0.4"].num_buckets, 256)

            self.vapi.lb_as_set_weight(
                pfx=vip, protocol=255, port=0, as_address="10.0.0.1", weight=50
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.1"].weight, 50)
            self.assertEqual(v2["10.0.0.1"].num_buckets, 150)
            self.assertEqual(v2["10.0.0.2"].weight, 100)
            self.assertEqual(v2["10.0.0.2"].num_buckets, 292)
            self.assertEqual(v2["10.0.0.3"].num_buckets, 291)
            self.assertEqual(v2["10.0.0.4"].num_buckets, 291)

            self.vapi.lb_as_set_weight(
                pfx=vip, protocol=255, port=0, as_address="10.0.0.2", weight=0
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.1"].num_buckets, 208)
            self.assertEqual(v2["10.0.0.2"].weight, 0)
            self.assertEqual(v2["10.0.0.2"].num_buckets, 0)
            self.assertEqual(v2["10.0.0.3"].num_buckets, 408)
            self.assertEqual(v2["10.0.0.4"].num_buckets, 408)

            # Add a new AS directly at weight 0 (no traffic until ramped up)
            self.vapi.lb_add_del_as_v2(
                pfx=vip, protocol=255, port=0, as_address="10.0.0.5", weight=0
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.5"].weight, 0)
            self.assertEqual(v2["10.0.0.5"].num_buckets, 0)
            self.assertEqual(v2["10.0.0.1"].num_buckets, 208)
            self.assertEqual(v2["10.0.0.3"].num_buckets, 408)
            self.assertEqual(v2["10.0.0.4"].num_buckets, 408)

            # Ramp it up to 50 — it should now take a proportional share
            self.vapi.lb_as_set_weight(
                pfx=vip, protocol=255, port=0, as_address="10.0.0.5", weight=50
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.5"].weight, 50)
            self.assertGreater(v2["10.0.0.5"].num_buckets, 0)
            self.assertEqual(v2["10.0.0.2"].num_buckets, 0)

            # Graceful drain: weight=0, is_flush=False. New flows stop,
            # existing sticky entries are preserved.
            self.vapi.lb_as_set_weight(
                pfx=vip,
                protocol=255,
                port=0,
                as_address="10.0.0.1",
                weight=0,
                is_flush=False,
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.1"].weight, 0)
            self.assertEqual(v2["10.0.0.1"].num_buckets, 0)

            # Hard drain: weight=0, is_flush=True. New flows stop AND
            # existing sticky entries pointing at this AS are evicted.
            self.vapi.lb_as_set_weight(
                pfx=vip,
                protocol=255,
                port=0,
                as_address="10.0.0.3",
                weight=0,
                is_flush=True,
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.3"].weight, 0)
            self.assertEqual(v2["10.0.0.3"].num_buckets, 0)
            # The remaining live ASes (10.0.0.4 weight=100, 10.0.0.5
            # weight=50) must together own every bucket.
            self.assertEqual(
                v2["10.0.0.4"].num_buckets + v2["10.0.0.5"].num_buckets, 1024
            )

            # Hard drain is idempotent and also works at nonzero weight
            # (rehash surviving stickies through the updated Maglev table).
            self.vapi.lb_as_set_weight(
                pfx=vip,
                protocol=255,
                port=0,
                as_address="10.0.0.4",
                weight=100,
                is_flush=True,
            )
            v2 = {str(d.app_srv): d for d in self.vapi.lb_as_v2_dump()}
            self.assertEqual(v2["10.0.0.4"].weight, 100)
            self.assertGreater(v2["10.0.0.4"].num_buckets, 0)

        finally:
            for a in ass + ["10.0.0.5"]:
                self.vapi.cli("lb as %s %s del flush" % (vip, a))
            self.vapi.cli("lb vip %s encap gre4 del" % vip)
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_gre4_vip_api(self):
        """Load Balancer IP4 GRE4 add/del VIP via lb_add_del_vip binary API"""
        try:
            self.vapi.lb_add_del_vip(
                pfx="90.0.0.0/8", encap=0, protocol=6, port=8298
            )  # GRE4, TCP/8298

            vips = self.vapi.lb_vip_dump()
            self.assertEqual(len(vips), 1)
            self.assertEqual(str(vips[0].vip.pfx), "90.0.0.0/8")
            self.assertEqual(vips[0].encap, 0)  # LB_API_ENCAP_TYPE_GRE4
            self.assertEqual(int(vips[0].vip.protocol), 6)
            self.assertEqual(vips[0].vip.port, 8298)

        finally:
            self.vapi.lb_add_del_vip(
                pfx="90.0.0.0/8", encap=0, protocol=6, port=8298, is_del=True
            )

    def test_lb_ip4_gre6_vip_v2_api(self):
        """Load Balancer IP4 GRE6 add/del VIP via lb_add_del_vip_v2 binary API"""
        try:
            self.vapi.lb_add_del_vip_v2(
                pfx="90.0.0.0/8", encap=1, protocol=6, port=8298
            )  # GRE6=1, TCP/8298

            vips = self.vapi.lb_vip_dump()
            self.assertEqual(len(vips), 1)
            self.assertEqual(str(vips[0].vip.pfx), "90.0.0.0/8")
            self.assertEqual(vips[0].encap, 1)  # LB_API_ENCAP_TYPE_GRE6
            self.assertEqual(int(vips[0].vip.protocol), 6)
            self.assertEqual(vips[0].vip.port, 8298)

        finally:
            self.vapi.lb_add_del_vip_v2(
                pfx="90.0.0.0/8", encap=1, protocol=6, port=8298, is_del=True
            )

    def test_lb_ip4_gre4_as_api(self):
        """Load Balancer IP4 GRE4 AS via lb_add_del_as binary API"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4")
            for i in range(1, 4):
                self.vapi.lb_add_del_as(pfx="90.0.0.0/8", as_address="10.0.0.%u" % i)

            # Delete+flush AS 10.0.0.1 via binary API
            self.vapi.lb_add_del_as(
                pfx="90.0.0.0/8",
                as_address="10.0.0.1",
                is_del=True,
                is_flush=True,
            )

            # Dump all ASs and verify exactly 2 remain active
            details = self.vapi.lb_as_dump()
            active = [d for d in details if d.flags & 1]
            self.assertEqual(len(active), 2)

        finally:
            # 10.0.0.1 already deleted; clean up the remaining two
            for i in range(2, 4):
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u del" % i)
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_gre4_as_api(self):
        """Load Balancer IP6 GRE4 AS via lb_add_del_as binary API"""
        try:
            self.vapi.cli("lb vip 2001::/16 encap gre4")
            for i in range(1, 4):
                self.vapi.lb_add_del_as(pfx="2001::/16", as_address="10.0.0.%u" % i)

            # Delete+flush AS 10.0.0.1 via binary API
            self.vapi.lb_add_del_as(
                pfx="2001::/16",
                as_address="10.0.0.1",
                is_del=True,
                is_flush=True,
            )

            # Dump all ASs and verify exactly 2 remain active
            details = self.vapi.lb_as_dump()
            active = [d for d in details if d.flags & 1]
            self.assertEqual(len(active), 2)

        finally:
            # 10.0.0.1 already deleted; clean up the remaining two
            for i in range(2, 4):
                self.vapi.cli("lb as 2001::/16 10.0.0.%u del" % i)
            self.vapi.cli("lb vip 2001::/16 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_as_dump_port_filter(self):
        """Load Balancer lb_as_dump binary API port filter"""
        try:
            # Two per-port VIPs on the same prefix, differing only by port
            self.vapi.lb_add_del_vip(
                pfx="2001::/16", encap=0, protocol=6, port=80
            )  # GRE4, TCP/80
            self.vapi.lb_add_del_vip(
                pfx="2001::/16", encap=0, protocol=6, port=443
            )  # GRE4, TCP/443

            # One AS per VIP
            self.vapi.lb_add_del_as(
                pfx="2001::/16", protocol=6, port=80, as_address="10.0.0.1"
            )
            self.vapi.lb_add_del_as(
                pfx="2001::/16", protocol=6, port=443, as_address="10.0.0.2"
            )

            # Dump all (zero prefix) → one entry per VIP (2 total)
            all_as = self.vapi.lb_as_dump()
            self.assertEqual(len(all_as), 2)

            # Filtered by port 80 → only the port-80 VIP's AS
            as80 = self.vapi.lb_as_dump(pfx="2001::/16", protocol=6, port=80)
            self.assertEqual(len(as80), 1)
            self.assertEqual(as80[0].vip.port, 80)
            self.assertEqual(str(as80[0].app_srv), "10.0.0.1")

            # Filtered by port 443 → only the port-443 VIP's AS
            as443 = self.vapi.lb_as_dump(pfx="2001::/16", protocol=6, port=443)
            self.assertEqual(len(as443), 1)
            self.assertEqual(as443[0].vip.port, 443)
            self.assertEqual(str(as443[0].app_srv), "10.0.0.2")

        finally:
            self.vapi.lb_add_del_as(
                pfx="2001::/16", protocol=6, port=80, as_address="10.0.0.1", is_del=True
            )
            self.vapi.lb_add_del_as(
                pfx="2001::/16",
                protocol=6,
                port=443,
                as_address="10.0.0.2",
                is_del=True,
            )
            self.vapi.lb_add_del_vip(
                pfx="2001::/16", encap=0, protocol=6, port=80, is_del=True
            )
            self.vapi.lb_add_del_vip(
                pfx="2001::/16", encap=0, protocol=6, port=443, is_del=True
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_gre4(self):
        """Load Balancer IP4 GRE4 on vip case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4")
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="gre4", isv4=True)

        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u del" % (asid))
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_sticky_cross_vip(self):
        """Load Balancer sticky table does not leak across VIPs"""
        try:
            self.vapi.lb_conf(
                ip4_src_address="39.40.41.42",
                ip6_src_address="2004::1",
                sticky_buckets_per_core=1,
            )
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4")
            self.vapi.cli("lb as 90.0.0.0/8 10.0.0.1")
            self.vapi.cli("lb vip 91.0.0.0/8 encap gre4")
            self.vapi.cli("lb as 91.0.0.0/8 10.0.0.2")

            flows = [("91.0.0.1", 1000)] + [("90.0.0.1", 2000 + i) for i in range(3)]
            # Wrap the four-slot prefetch ring repeatedly, including its tail,
            # then repeat the same flows to exercise sticky-table hits.
            alternating = [("90.0.0.1", 2000), ("91.0.0.1", 1000)] * 32
            alternating += [("90.0.0.1", 2000)]
            expect = {"90.0.0.1": "10.0.0.1", "91.0.0.1": "10.0.0.2"}
            for burst, burst_flows in enumerate(
                (flows + flows[1:], alternating, alternating)
            ):
                with self.subTest(burst=burst):
                    pkts = [
                        Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
                        / IP(src="40.0.0.1", dst=dst)
                        / UDP(sport=sport, dport=20000)
                        / Raw(b"\xa5" * 100)
                        for dst, sport in burst_flows
                    ]
                    self.pg0.add_stream(pkts)
                    self.pg_enable_capture(self.pg_interfaces)
                    self.pg_start()

                    for p in self.pg1.get_capture(len(pkts)):
                        inner = IP(scapy.compat.raw(p[GRE].payload))
                        self.assertEqual(p[IP].dst, expect[inner.dst])

        finally:
            self.vapi.cli("lb as 90.0.0.0/8 10.0.0.1 del")
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre4 del")
            self.vapi.cli("lb as 91.0.0.0/8 10.0.0.2 del")
            self.vapi.cli("lb vip 91.0.0.0/8 encap gre4 del")
            self.vapi.lb_conf(
                ip4_src_address="39.40.41.42",
                ip6_src_address="2004::1",
                sticky_buckets_per_core=1024,
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_gre4(self):
        """Load Balancer IP6 GRE4 on vip case"""

        try:
            self.vapi.cli("lb vip 2001::/16 encap gre4")
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 10.0.0.%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre4", isv4=False)
        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 10.0.0.%u del" % (asid))
            self.vapi.cli("lb vip 2001::/16 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_gre6(self):
        """Load Balancer IP4 GRE6 on vip case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre6")
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 2002::%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre6", isv4=True)
        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 2002::%u del" % (asid))
            self.vapi.cli("lb vip 90.0.0.0/8 encap gre6 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_gre6(self):
        """Load Balancer IP6 GRE6 on vip case"""
        try:
            self.vapi.cli("lb vip 2001::/16 encap gre6")
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 2002::%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre6", isv4=False)
        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 2002::%u del" % (asid))
            self.vapi.cli("lb vip 2001::/16 encap gre6 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_gre4_port(self):
        """Load Balancer IP4 GRE4 on per-port-vip case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 protocol udp port 20000 encap gre4")
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="gre4", isv4=True)

        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u del" % (asid)
                )
            self.vapi.cli("lb vip 90.0.0.0/8 protocol udp port 20000 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_gre4_port(self):
        """Load Balancer IP6 GRE4 on per-port-vip case"""

        try:
            self.vapi.cli("lb vip 2001::/16 protocol udp port 20000 encap gre4")
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 10.0.0.%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre4", isv4=False)
        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 10.0.0.%u del" % (asid)
                )
            self.vapi.cli("lb vip 2001::/16 protocol udp port 20000 encap gre4 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_gre6_port(self):
        """Load Balancer IP4 GRE6 on per-port-vip case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 protocol udp port 20000 encap gre6")
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 2002::%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre6", isv4=True)
        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 2002::%u del" % (asid)
                )
            self.vapi.cli("lb vip 90.0.0.0/8 protocol udp port 20000 encap gre6 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_gre6_port(self):
        """Load Balancer IP6 GRE6 on per-port-vip case"""
        try:
            self.vapi.cli("lb vip 2001::/16 protocol udp port 20000 encap gre6")
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 2002::%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            self.checkCapture(encap="gre6", isv4=False)
        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 2002::%u del" % (asid)
                )
            self.vapi.cli("lb vip 2001::/16 protocol udp port 20000 encap gre6 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_l3dsr(self):
        """Load Balancer IP4 L3DSR on vip case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 encap l3dsr dscp 7")
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="l3dsr", isv4=True)

        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u del" % (asid))
            self.vapi.cli("lb vip 90.0.0.0/8 encap l3dsr dscp 7 del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_l3dsr_src_ip_sticky(self):
        """Load Balancer IP4 L3DSR on vip with src_ip_sticky case"""
        try:
            self.vapi.cli("lb vip 90.0.0.0/8 encap l3dsr dscp 7 src_ip_sticky")
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u" % (asid))

            # Generate duplicated packets
            pkts = self.generatePackets(self.pg0, isv4=True)
            pkts = pkts[: len(pkts) // 2]
            pkts = pkts + pkts

            self.pg0.add_stream(pkts)
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="l3dsr", isv4=True, src_ip_sticky=True)

        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 90.0.0.0/8 10.0.0.%u del" % (asid))
            self.vapi.cli("lb vip 90.0.0.0/8 encap l3dsr dscp 7 src_ip_sticky del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_l3dsr_port(self):
        """Load Balancer IP4 L3DSR on per-port-vip case"""
        try:
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap l3dsr dscp 7"
            )
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="l3dsr", isv4=True)

        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u del" % (asid)
                )
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap l3dsr dscp 7 del"
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_l3dsr_port_src_ip_sticky(self):
        """Load Balancer IP4 L3DSR on per-port-vip with src_ip_sticky case"""
        try:
            # This VIP at port 1000 does not receive packets, but is defined
            # as a dummy to verify that the src_ip_sticky flag can be set
            # independently for each port.
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 10000 encap l3dsr dscp 7"
            )
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap l3dsr dscp 7 src_ip_sticky"
            )
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u" % (asid)
                )

            # Generate duplicated packets
            pkts = self.generatePackets(self.pg0, isv4=True)
            pkts = pkts[: len(pkts) // 2]
            pkts = pkts + pkts

            self.pg0.add_stream(pkts)
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="l3dsr", isv4=True, src_ip_sticky=True)

        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u del" % (asid)
                )
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap l3dsr dscp 7 src_ip_sticky del"
            )
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 10000 encap l3dsr dscp 7 del"
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_nat4_port(self):
        """Load Balancer IP4 NAT4 on per-port-vip case"""
        try:
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap nat4"
                " type clusterip target_port 3307"
            )
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=True))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="nat4", isv4=True)

        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u del" % (asid)
                )
            self.vapi.cli(
                "lb vip 90.0.0.0/8 protocol udp port 20000 encap nat4"
                " type clusterip target_port 3307 del"
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_nat4_port_reply(self):
        """Load Balancer IP4 NAT4 on per-port-vip case, return path"""
        vip = "lb vip 90.0.0.0/8 protocol udp port 20000 encap nat4"
        vip += " type clusterip target_port 3307"
        lb_as = "lb as 90.0.0.0/8 protocol udp port 20000 10.0.0.%u"
        try:
            self.vapi.cli(vip)
            for asid in self.ass:
                self.vapi.cli(lb_as % asid)
            self.vapi.cli("lb set interface nat4 in %s" % self.pg1.name)

            # AS:3307 -> client becomes VIP prefix:20000 -> client
            pkts = [
                Ether(dst=self.pg1.local_mac, src=self.pg1.remote_mac)
                / IP(dst=self.pg0.remote_ip4, src="10.0.0.%u" % asid)
                / UDP(sport=3307, dport=10000 + asid)
                / Raw(b"\xa5" * 64)
                for asid in self.ass
            ]
            out = self.send_and_expect(self.pg1, pkts, self.pg0)
            for p in out:
                self.assertEqual(p[IP].src, "90.0.0.0")
                self.assertEqual(p[IP].dst, self.pg0.remote_ip4)
                self.assertEqual(p[UDP].sport, 20000)
                self.assert_ip_checksum_valid(p)
                self.assert_udp_checksum_valid(p)

        finally:
            self.vapi.cli("lb set interface nat4 in %s del" % self.pg1.name)
            for asid in self.ass:
                self.vapi.cli((lb_as + " del") % asid)
            self.vapi.cli(vip + " del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip4_nat4_tcp_port(self):
        """Load Balancer IP4 NAT4 on per-port-vip case, TCP both ways"""
        vip = "lb vip 90.0.0.0/8 protocol tcp port 20000 encap nat4"
        vip += " type clusterip target_port 3307"
        lb_as = "lb as 90.0.0.0/8 protocol tcp port 20000 10.0.0.%u"
        try:
            self.vapi.cli(vip)
            for asid in self.ass:
                self.vapi.cli(lb_as % asid)
            self.vapi.cli("lb set interface nat4 in %s" % self.pg1.name)

            # client -> VIP:20000 becomes client -> AS:3307
            pkts = [
                Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
                / IP(dst="90.0.0.%u" % i, src="40.0.0.%u" % i)
                / TCP(sport=10000 + i, dport=20000, flags="S")
                / Raw(b"\xa5" * 64)
                for i in self.packets
            ]
            out = self.send_and_expect(self.pg0, pkts, self.pg1)
            load = [0] * len(self.ass)
            for p in out:
                asid = int(p[IP].dst.split(".")[3])
                self.assertEqual(p[IP].dst, "10.0.0.%u" % asid)
                load[asid] += 1
                self.assertEqual(p[IP].src, "40.0.0.%u" % (p[TCP].sport - 10000))
                self.assertEqual(p[TCP].dport, 3307)
                self.assert_ip_checksum_valid(p)
                self.assert_tcp_checksum_valid(p)
            for asid in self.ass:
                self.assertNotEqual(load[asid], 0)

            # AS:3307 -> client becomes VIP prefix:20000 -> client
            pkts = [
                Ether(dst=self.pg1.local_mac, src=self.pg1.remote_mac)
                / IP(dst=self.pg0.remote_ip4, src="10.0.0.%u" % asid)
                / TCP(sport=3307, dport=10000 + asid, flags="SA")
                / Raw(b"\xa5" * 64)
                for asid in self.ass
            ]
            out = self.send_and_expect(self.pg1, pkts, self.pg0)
            for p in out:
                self.assertEqual(p[IP].src, "90.0.0.0")
                self.assertEqual(p[IP].dst, self.pg0.remote_ip4)
                self.assertEqual(p[TCP].sport, 20000)
                self.assert_ip_checksum_valid(p)
                self.assert_tcp_checksum_valid(p)

        finally:
            self.vapi.cli("lb set interface nat4 in %s del" % self.pg1.name)
            for asid in self.ass:
                self.vapi.cli((lb_as + " del") % asid)
            self.vapi.cli(vip + " del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_nat6_port(self):
        """Load Balancer IP6 NAT6 on per-port-vip case"""
        try:
            self.vapi.cli(
                "lb vip 2001::/16 protocol udp port 20000 encap nat6"
                " type clusterip target_port 3307"
            )
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 2002::%u" % (asid)
                )

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="nat6", isv4=False)

        finally:
            for asid in self.ass:
                self.vapi.cli(
                    "lb as 2001::/16 protocol udp port 20000 2002::%u del" % (asid)
                )
            self.vapi.cli(
                "lb vip 2001::/16 protocol udp port 20000 encap nat6"
                " type clusterip target_port 3307 del"
            )
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_nat6_noport(self):
        """Load Balancer IP6 NAT6_NOPORT on vip case"""
        try:
            self.vapi.cli("lb vip 2001::/16 encap nat6-noport")
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 2002::%u" % (asid))

            self.pg0.add_stream(self.generatePackets(self.pg0, isv4=False))
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()
            self.checkCapture(encap="nat6-noport", isv4=False)

        finally:
            for asid in self.ass:
                self.vapi.cli("lb as 2001::/16 2002::%u del" % (asid))
            self.vapi.cli("lb vip 2001::/16 encap nat6-noport del")
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_nat6_noport_tcp(self):
        """Load Balancer IP6 NAT6_NOPORT forwards TCP (unlike NAT6)"""
        vip_pfx = "2001:db8:10::/64"
        as_addr = "2002::100"
        try:
            self.vapi.cli("lb vip %s encap nat6-noport" % vip_pfx)
            self.vapi.cli("lb as %s %s" % (vip_pfx, as_addr))

            pkt = (
                Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
                / IPv6(src=self.pg0.remote_ip6, dst="2001:db8:10::1")
                / TCP(sport=10000, dport=20000)
                / Raw(b"\x5a" * 32)
            )
            self.pg0.add_stream([pkt])
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            rx = self.pg1.get_capture(1)
            self.pg0.assert_nothing_captured()
            p = rx[0]
            ip6 = p[IPv6]
            self.assertEqual(ip6.src, self.pg0.remote_ip6)
            self.assertEqual(
                socket.inet_pton(socket.AF_INET6, ip6.dst),
                socket.inet_pton(socket.AF_INET6, as_addr),
            )
            # Unlike NAT6 (which drops non-UDP), NAT6_NOPORT forwards TCP
            # with the port left untouched.
            self.assertEqual(p[TCP].sport, 10000)
            self.assertEqual(p[TCP].dport, 20000)
            self.assert_tcp_checksum_valid(p)

        finally:
            self.vapi.cli("lb as %s %s del" % (vip_pfx, as_addr))
            self.vapi.cli("lb vip %s encap nat6-noport del" % vip_pfx)
            self.vapi.cli("test lb flowtable flush")

    def test_lb_ip6_nat6_noport_icmp6(self):
        """Load Balancer IP6 NAT6_NOPORT forwards ICMP6 (unlike NAT6)"""
        vip_pfx = "2001:db8:10::/64"
        as_addr = "2002::100"
        try:
            self.vapi.cli("lb vip %s encap nat6-noport" % vip_pfx)
            self.vapi.cli("lb as %s %s" % (vip_pfx, as_addr))

            pkt = (
                Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
                / IPv6(src=self.pg0.remote_ip6, dst="2001:db8:10::1")
                / ICMPv6EchoRequest()
                / Raw(b"\x5a" * 32)
            )
            self.pg0.add_stream([pkt])
            self.pg_enable_capture(self.pg_interfaces)
            self.pg_start()

            rx = self.pg1.get_capture(1)
            self.pg0.assert_nothing_captured()
            p = rx[0]
            ip6 = p[IPv6]
            self.assertEqual(ip6.src, self.pg0.remote_ip6)
            self.assertEqual(
                socket.inet_pton(socket.AF_INET6, ip6.dst),
                socket.inet_pton(socket.AF_INET6, as_addr),
            )
            self.assertIn(ICMPv6EchoRequest, p)
            self.assert_icmpv6_checksum_valid(p)

        finally:
            self.vapi.cli("lb as %s %s del" % (vip_pfx, as_addr))
            self.vapi.cli("lb vip %s encap nat6-noport del" % vip_pfx)
            self.vapi.cli("test lb flowtable flush")
