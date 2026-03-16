#!/usr/bin/env python3

import socket
from util import ip4_range, reassemble4
import unittest
from framework import VppTestCase
from asfframework import VppTestRunner
from template_bd import BridgeDomain

from scapy.layers.l2 import Ether
from scapy.layers.l2 import ARP
from scapy.packet import Raw, bind_layers
from scapy.utils import wrpcap
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.vxlan import VXLAN
from scapy.contrib.mpls import MPLS

import util
from vpp_ip_route import VppIpRoute, VppRoutePath, VppIpTable, FibPathType, find_route
from vpp_vxlan_tunnel import VppVxlanTunnel, find_vxlan_tunnel_endpoints
from vpp_ip import INVALID_INDEX
from vpp_neighbor import VppNeighbor
from config import config
from vpp_yaml_testcase import VppYamlTestCase


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlan(BridgeDomain, VppTestCase):
    """VXLAN Test Case"""

    def __init__(self, *args):
        BridgeDomain.__init__(self)
        VppTestCase.__init__(self, *args)

    def encapsulate(self, pkt, vni):
        """
        Encapsulate the original payload frame by adding VXLAN header with its
        UDP, IP and Ethernet fields
        """
        return (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
            / UDP(sport=self.dport, dport=self.dport, chksum=0)
            / VXLAN(vni=vni, flags=self.flags)
            / pkt
        )

    def ip_range(self, start, end):
        """range of remote ip's"""
        return ip4_range(self.pg0.remote_ip4, start, end)

    def encap_mcast(self, pkt, src_ip, src_mac, vni):
        """
        Encapsulate the original payload frame by adding VXLAN header with its
        UDP, IP and Ethernet fields
        """
        return (
            Ether(src=src_mac, dst=self.mcast_mac)
            / IP(src=src_ip, dst=self.mcast_ip4)
            / UDP(sport=self.dport, dport=self.dport, chksum=0)
            / VXLAN(vni=vni, flags=self.flags)
            / pkt
        )

    def decapsulate(self, pkt):
        """
        Decapsulate the original payload frame by removing VXLAN header
        """
        # check if is set I flag
        self.assertEqual(pkt[VXLAN].flags, int("0x8", 16))
        return pkt[VXLAN].payload

    # Method for checking VXLAN encapsulation.
    #
    def check_encapsulation(self, pkt, vni, local_only=False, mcast_pkt=False):
        # TODO: add error messages
        # Verify source MAC is VPP_MAC and destination MAC is MY_MAC resolved
        #  by VPP using ARP.
        self.assertEqual(pkt[Ether].src, self.pg0.local_mac)
        if not local_only:
            if not mcast_pkt:
                self.assertEqual(pkt[Ether].dst, self.pg0.remote_mac)
            else:
                self.assertEqual(pkt[Ether].dst, type(self).mcast_mac)
        # Verify VXLAN tunnel source IP is VPP_IP and destination IP is MY_IP.
        self.assertEqual(pkt[IP].src, self.pg0.local_ip4)
        if not local_only:
            if not mcast_pkt:
                self.assertEqual(pkt[IP].dst, self.pg0.remote_ip4)
            else:
                self.assertEqual(pkt[IP].dst, type(self).mcast_ip4)
        # Verify UDP destination port is VXLAN 4789, source UDP port could be
        #  arbitrary.
        self.assertEqual(pkt[UDP].dport, self.dport)
        # Verify UDP checksum
        self.assert_udp_checksum_valid(pkt)
        # Verify VNI
        self.assertEqual(pkt[VXLAN].vni, vni)

    @classmethod
    def create_vxlan_flood_test_bd(cls, vni, n_ucast_tunnels, port):
        # Create 10 ucast vxlan tunnels under bd
        ip_range_start = 10
        ip_range_end = ip_range_start + n_ucast_tunnels
        next_hop_address = cls.pg0.remote_ip4
        for dest_ip4 in ip4_range(next_hop_address, ip_range_start, ip_range_end):
            # add host route so dest_ip4 will not be resolved
            rip = VppIpRoute(
                cls,
                dest_ip4,
                32,
                [VppRoutePath(next_hop_address, INVALID_INDEX)],
                register=False,
            )
            rip.add_vpp_config()

            r = VppVxlanTunnel(
                cls,
                src=cls.pg0.local_ip4,
                src_port=port,
                dst_port=port,
                dst=dest_ip4,
                vni=vni,
            )
            r.add_vpp_config()
            cls.vapi.sw_interface_set_l2_bridge(r.sw_if_index, bd_id=vni)

    @classmethod
    def add_del_shared_mcast_dst_load(cls, port, is_add):
        """
        add or del tunnels sharing the same mcast dst
        to test vxlan ref_count mechanism
        """
        n_shared_dst_tunnels = 20
        vni_start = 10000
        vni_end = vni_start + n_shared_dst_tunnels
        for vni in range(vni_start, vni_end):
            r = VppVxlanTunnel(
                cls,
                src=cls.pg0.local_ip4,
                src_port=port,
                dst_port=port,
                dst=cls.mcast_ip4,
                mcast_sw_if_index=1,
                vni=vni,
            )
            if is_add:
                r.add_vpp_config()
                if r.sw_if_index == 0xFFFFFFFF:
                    raise ValueError("bad sw_if_index: ~0")
            else:
                r.remove_vpp_config()

    @classmethod
    def add_shared_mcast_dst_load(cls, port):
        cls.add_del_shared_mcast_dst_load(port=port, is_add=1)

    @classmethod
    def del_shared_mcast_dst_load(cls, port):
        cls.add_del_shared_mcast_dst_load(port=port, is_add=0)

    @classmethod
    def add_del_mcast_tunnels_load(cls, port, is_add):
        """
        add or del tunnels to test vxlan stability
        """
        n_distinct_dst_tunnels = 200
        ip_range_start = 10
        ip_range_end = ip_range_start + n_distinct_dst_tunnels
        for dest_ip4 in ip4_range(cls.mcast_ip4, ip_range_start, ip_range_end):
            vni = bytearray(socket.inet_pton(socket.AF_INET, dest_ip4))[3]
            r = VppVxlanTunnel(
                cls,
                src=cls.pg0.local_ip4,
                src_port=port,
                dst_port=port,
                dst=dest_ip4,
                mcast_sw_if_index=1,
                vni=vni,
            )
            if is_add:
                r.add_vpp_config()
            else:
                r.remove_vpp_config()

    @classmethod
    def add_mcast_tunnels_load(cls, port):
        cls.add_del_mcast_tunnels_load(port=port, is_add=1)

    @classmethod
    def del_mcast_tunnels_load(cls, port):
        cls.add_del_mcast_tunnels_load(port=port, is_add=0)

    # Class method to start the VXLAN test case.
    #  Overrides setUpClass method in VppTestCase class.
    #  Python try..except statement is used to ensure that the tear down of
    #  the class will be executed even if exception is raised.
    #  @param cls The class pointer.
    @classmethod
    def setUpClass(cls):
        super(TestVxlan, cls).setUpClass()

        try:
            cls.flags = 0x8

            # Create 2 pg interfaces.
            cls.create_pg_interfaces(range(4))
            for pg in cls.pg_interfaces:
                pg.admin_up()

            # Configure IPv4 addresses on VPP pg0.
            cls.pg0.config_ip4()

            # Resolve MAC address for VPP's IP address on pg0.
            cls.pg0.resolve_arp()

            # Our Multicast address
            cls.mcast_ip4 = "239.1.1.1"
            cls.mcast_mac = util.mcast_ip_to_mac(cls.mcast_ip4)
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        super(TestVxlan, cls).tearDownClass()

    def setUp(self):
        super(TestVxlan, self).setUp()

    def createVxLANInterfaces(self, port=4789):
        # Create VXLAN VTEP on VPP pg0, and put vxlan_tunnel0 and pg1
        #  into BD.
        self.dport = port

        self.single_tunnel_vni = 0x12345
        self.single_tunnel_bd = 1
        r = VppVxlanTunnel(
            self,
            src=self.pg0.local_ip4,
            dst=self.pg0.remote_ip4,
            src_port=self.dport,
            dst_port=self.dport,
            vni=self.single_tunnel_vni,
        )
        r.add_vpp_config()
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=r.sw_if_index, bd_id=self.single_tunnel_bd
        )
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.pg1.sw_if_index, bd_id=self.single_tunnel_bd
        )

        # Setup vni 2 to test multicast flooding
        self.n_ucast_tunnels = 10
        self.mcast_flood_bd = 2
        self.create_vxlan_flood_test_bd(
            self.mcast_flood_bd, self.n_ucast_tunnels, self.dport
        )
        r = VppVxlanTunnel(
            self,
            src=self.pg0.local_ip4,
            dst=self.mcast_ip4,
            src_port=self.dport,
            dst_port=self.dport,
            mcast_sw_if_index=1,
            vni=self.mcast_flood_bd,
        )
        r.add_vpp_config()
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=r.sw_if_index, bd_id=self.mcast_flood_bd
        )
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.pg2.sw_if_index, bd_id=self.mcast_flood_bd
        )

        # Add and delete mcast tunnels to check stability
        self.add_shared_mcast_dst_load(self.dport)
        self.add_mcast_tunnels_load(self.dport)
        self.del_shared_mcast_dst_load(self.dport)
        self.del_mcast_tunnels_load(self.dport)

        # Setup vni 3 to test unicast flooding
        self.ucast_flood_bd = 3
        self.create_vxlan_flood_test_bd(
            self.ucast_flood_bd, self.n_ucast_tunnels, self.dport
        )
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.pg3.sw_if_index, bd_id=self.ucast_flood_bd
        )

        # Set scapy listen custom port for VxLAN
        bind_layers(UDP, VXLAN, dport=self.dport)

    def encap_packets(self):
        def encap_frames(frame, n=10):
            frames = []

            # Provide IP flow hash difference.
            for i in range(n):
                p = frame.copy()
                p[UDP].dport += i
                frames.append(p)

            self.pg1.add_stream(frames)

            self.pg0.enable_capture()
            self.pg_start()

            # Pick received frames and check if they're correctly encapsulated.
            out = self.pg0.get_capture(n)
            sports = set()
            for i in range(n):
                pkt = out[i]
                self.check_encapsulation(pkt, self.single_tunnel_vni)

                payload = self.decapsulate(pkt)
                self.assert_eq_pkts(payload, frames[i])

                sports.add(pkt[UDP].sport)

            # Check src port randomization presence, not concerned with the
            # src ports split ratio, just as long as there are more then one.
            self.assertGreaterEqual(len(sports), min(n, 2))

        frame_ip4 = (
            Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
            / IP(src="4.3.2.1", dst="1.2.3.4")
            / UDP(sport=20000, dport=10000)
            / Raw("\xa5" * 100)
        )
        encap_frames(frame_ip4)

        frame_ip6 = (
            Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
            / IPv6(src="2001:db8::4321", dst="2001:db8::1234")
            / UDP(sport=20000, dport=10000)
            / Raw("\xa5" * 100)
        )
        encap_frames(frame_ip6)

        frame_mpls4 = (
            Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
            / MPLS(label=44, ttl=64)
            / IP(src="4.3.2.1", dst="1.2.3.4")
            / UDP(sport=20000, dport=10000)
            / Raw("\xa5" * 100)
        )
        encap_frames(frame_mpls4)

        frame_mpls6 = (
            Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
            / MPLS(label=44, ttl=64)
            / IPv6(src="2001:db8::4321", dst="2001:db8::1234")
            / UDP(sport=20000, dport=10000)
            / Raw("\xa5" * 100)
        )
        encap_frames(frame_mpls6)

    def encap_big_packet(self):
        self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [1500, 0, 0, 0])

        frame = (
            Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
            / IP(src="4.3.2.1", dst="1.2.3.4")
            / UDP(sport=20000, dport=10000)
            / Raw(b"\xa5" * 1450)
        )

        self.pg1.add_stream([frame])

        self.pg0.enable_capture()

        self.pg_start()

        # Pick first received frame and check if it's correctly encapsulated.
        out = self.pg0.get_capture(2)
        ether = out[0]
        pkt = reassemble4(out)
        pkt = ether / pkt
        self.check_encapsulation(pkt, self.single_tunnel_vni)

        payload = self.decapsulate(pkt)
        # TODO: Scapy bug?
        # self.assert_eq_pkts(payload, frame)

    """
    Tests with default port (4789)
    """

    def test_decap(self):
        """Decapsulation test
        from BridgeDoman
        """
        self.createVxLANInterfaces()
        super(TestVxlan, self).test_decap()

    def test_encap(self):
        """Encapsulation test
        from BridgeDoman
        """
        self.createVxLANInterfaces()
        self.encap_packets()

    def test_encap_big_packet(self):
        """Encapsulation test send big frame from pg1
        Verify receipt of encapsulated frames on pg0
        """
        self.createVxLANInterfaces()
        self.encap_big_packet()

    def test_ucast_flood(self):
        """Unicast flood test
        from BridgeDoman
        """
        self.createVxLANInterfaces()
        super(TestVxlan, self).test_ucast_flood()

    def test_mcast_flood(self):
        """Multicast flood test
        from BridgeDoman
        """
        self.createVxLANInterfaces()
        super(TestVxlan, self).test_mcast_flood()

    def test_mcast_rcv(self):
        """Multicast receive test
        from BridgeDoman
        """
        self.createVxLANInterfaces()
        super(TestVxlan, self).test_mcast_rcv()

    """
    Tests with custom port
    """

    def test_decap_custom_port(self):
        """Decapsulation test custom port
        from BridgeDoman
        """
        self.createVxLANInterfaces(1111)
        super(TestVxlan, self).test_decap()

    def test_encap_custom_port(self):
        """Encapsulation test custom port
        from BridgeDoman
        """
        self.createVxLANInterfaces(1111)
        super(TestVxlan, self).test_encap()

    def test_ucast_flood_custom_port(self):
        """Unicast flood test custom port
        from BridgeDoman
        """
        self.createVxLANInterfaces(1111)
        super(TestVxlan, self).test_ucast_flood()

    def test_mcast_flood_custom_port(self):
        """Multicast flood test custom port
        from BridgeDoman
        """
        self.createVxLANInterfaces(1111)
        super(TestVxlan, self).test_mcast_flood()

    def test_mcast_rcv_custom_port(self):
        """Multicast receive test custom port
        from BridgeDoman
        """
        self.createVxLANInterfaces(1111)
        super(TestVxlan, self).test_mcast_rcv()

    # Method to define VPP actions before tear down of the test case.
    #  Overrides tearDown method in VppTestCase class.
    #  @param self The object pointer.

    def tearDown(self):
        super(TestVxlan, self).tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show bridge-domain 1 detail"))
        self.logger.info(self.vapi.cli("show bridge-domain 2 detail"))
        self.logger.info(self.vapi.cli("show bridge-domain 3 detail"))
        self.logger.info(self.vapi.cli("show vxlan tunnel"))


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlan2(VppTestCase):
    """VXLAN Test Case"""

    def setUp(self):
        super(TestVxlan2, self).setUp()

        # Create 2 pg interfaces.
        self.create_pg_interfaces(range(4))
        for pg in self.pg_interfaces:
            pg.admin_up()

        # Configure IPv4 addresses on VPP pg0.
        self.pg0.config_ip4()
        self.pg0.resolve_arp()

    def tearDown(self):
        super(TestVxlan2, self).tearDown()

    def test_xconnect(self):
        """VXLAN source address not local"""

        #
        # test the broken configuration of a VXLAN tunnel whose
        # source address is not local ot the box. packets sent
        # through the tunnel should be dropped
        #
        t = VppVxlanTunnel(self, src="10.0.0.5", dst=self.pg0.local_ip4, vni=1000)
        t.add_vpp_config()
        t.admin_up()

        self.vapi.sw_interface_set_l2_xconnect(
            t.sw_if_index, self.pg1.sw_if_index, enable=1
        )
        self.vapi.sw_interface_set_l2_xconnect(
            self.pg1.sw_if_index, t.sw_if_index, enable=1
        )

        p = (
            Ether(src="00:11:22:33:44:55", dst="00:00:00:11:22:33")
            / IP(src="4.3.2.1", dst="1.2.3.4")
            / UDP(sport=20000, dport=10000)
            / Raw(b"\xa5" * 1450)
        )

        rx = self.send_and_assert_no_replies(self.pg1, [p])


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlanL2Mode(VppTestCase):
    """VXLAN Test Case"""

    def setUp(self):
        super(TestVxlanL2Mode, self).setUp()

        # Create 2 pg interfaces.
        self.create_pg_interfaces(range(2))
        for pg in self.pg_interfaces:
            pg.admin_up()

        # Configure IPv4 addresses on VPP pg0.
        self.pg0.config_ip4()
        self.pg0.resolve_arp()

        # Configure IPv4 addresses on VPP pg1.
        self.pg1.config_ip4()

    def tearDown(self):
        super(TestVxlanL2Mode, self).tearDown()

    def test_l2_mode(self):
        """VXLAN L2 mode"""
        t = VppVxlanTunnel(
            self, src=self.pg0.local_ip4, dst=self.pg0.remote_ip4, vni=1000, is_l3=False
        )
        t.add_vpp_config()
        t.config_ip4()
        t.admin_up()

        dstIP = t.local_ip4[:-1] + "2"

        # Create a packet to send
        p = (
            Ether(dst=self.pg1.local_mac, src=self.pg1.remote_mac)
            / IP(src=self.pg1.local_ip4, dst=dstIP)
            / UDP(sport=555, dport=556)
            / Raw(b"\x00" * 80)
        )

        # Expect ARP request
        rx = self.send_and_expect(self.pg1, [p], self.pg0)
        for p in rx:
            self.assertEqual(p[Ether].dst, self.pg0.remote_mac)
            self.assertEqual(p[Ether].src, self.pg0.local_mac)
            self.assertEqual(p[ARP].op, 1)
            self.assertEqual(p[ARP].pdst, dstIP)

        # Resolve ARP
        VppNeighbor(self, t.sw_if_index, self.pg1.remote_mac, dstIP).add_vpp_config()

        # Send packets
        NUM_PKTS = 128
        p.dst = self.pg1.local_mac
        rx = self.send_and_expect(self.pg1, p * NUM_PKTS, self.pg0)
        self.assertEqual(NUM_PKTS, len(rx))


class TestVxlanRouting(VppTestCase):
    """VXLAN Routing Test Case"""

    def setUp(self):
        super(TestVxlanRouting, self).setUp()

        # Create pg interface.
        self.create_pg_interfaces(range(1))
        for pg in self.pg_interfaces:
            pg.admin_up()

        # Configure IPv4 addresses on VPP pg0.
        self.pg0.config_ip4()
        self.pg0.resolve_arp()

    def tearDown(self):
        super(TestVxlanRouting, self).tearDown()

    def route_lookup(self, prefix, exact, table_id=0):
        return self.vapi.api(
            self.vapi.papi.ip_route_lookup,
            {
                "table_id": table_id,
                "exact": exact,
                "prefix": prefix,
            },
        )

    def test_dst_tracking(self):
        """VXLAN destination tracking"""

        # Create non-default table
        table = VppIpTable(self, 1, False)
        table.add_vpp_config()

        # Create drop prefix in non-default table
        drop_route = VppIpRoute(
            self,
            "1.1.2.0",
            24,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, type=FibPathType.FIB_PATH_TYPE_DROP)],
            table_id=table.table_id,
        )
        drop_route.add_vpp_config()

        # Create tunnel dst host route via nh in default table
        dst_route = VppIpRoute(
            self,
            "1.1.2.1",
            32,
            [VppRoutePath(self.pg0.remote_ip4, 0xFFFFFFFF, 0)],
            table_id=table.table_id,
        )
        dst_route.add_vpp_config()

        # Create tunnels, using tunnel using dst route tracking
        tunnels = []
        for i in range(3):
            t = VppVxlanTunnel(
                self,
                src=self.pg0.local_ip4,
                dst="1.1.2.1",
                vni=1000 + i,
                encap_vrf_id=table.table_id,
            )
            t.add_vpp_config()
            t.config_ip4()
            t.admin_up()
            tunnels.append(t)

        # Remove first dst host route
        dst_route.remove_vpp_config()
        self.assertFalse(dst_route.query_vpp_config())
        self.assertTrue(self.route_lookup("1.1.2.1/32", True, table.table_id))

        # Remove less specific drop route
        drop_route.remove_vpp_config()
        self.assertFalse(drop_route.query_vpp_config())
        self.assertTrue(self.route_lookup("1.1.2.1/32", True, table.table_id))

        # Remove first tunnel
        tunnels[0].admin_down()
        tunnels[0].remove_vpp_config()
        self.assertTrue(self.route_lookup("1.1.2.1/32", True, table.table_id))

        # Remove table, should be still locked
        table.remove_vpp_config()
        self.assertTrue(table.query_vpp_config())

        # Remove next tunnel, table should be still locked
        tunnels[1].admin_down()
        tunnels[1].remove_vpp_config()
        self.assertTrue(self.route_lookup("1.1.2.1/32", True, table.table_id))

        # Remove last tunnel, table should be gone
        tunnels[2].admin_down()
        tunnels[2].remove_vpp_config()
        self.assertFalse(table.query_vpp_config())


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlanYamlConfig(VppYamlTestCase):
    """the interfaces of type vxlan of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
bridges:
  br0:
    members:
      - { interface: vx0 }
interfaces:
  lo0:
    type: loopback
    state: up
    ip4: { address: 10.1.1.1/24 }
    ip6: { address: fd01::1/64 }
    vxlan-bypass: { ip4: true }
  vx0:
    type: vxlan
    vxlan: { src: 10.1.1.1, dst: 10.1.1.2, vni: 13, instance: 7 }
    mode: l2
    state: up
  vx1:
    type: vxlan
    vxlan:
      src: 10.1.1.1
      dst: 239.1.1.1
      mcast-interface: lo0
      vni: 14
      src-port: 5000
      dst-port: 5001
    state: up
  vx2:
    type: vxlan
    vxlan: { src: fd01::1, dst: fd01::2, vni: 15, l3: true }
    state: up
    ip4: { address: 192.168.50.1/30 }
"""

    def test_yaml_config(self):
        """unicast, multicast and l3 tunnels, a tunnel in a bridge and the bypass"""
        out = self.vapi.cli("show vxlan tunnel")
        self.assertIn(
            "instance 7 src 10.1.1.1 dst 10.1.1.2 src_port 4789 dst_port 4789 vni 13 ",
            out,
        )
        self.assertIn("dst 239.1.1.1 src_port 5000 dst_port 5001 vni 14 ", out)
        self.assertIn("mcast-sw-if-idx", out)
        self.assertIn(
            "src fd01::1 dst fd01::2 src_port 4789 dst_port 4789 vni 15 ", out
        )
        self.assertIn("decap-next-index", out)
        self.assertIn("l2 bridge vx0", self.vapi.cli("show mode"))
        self.assertIn("L3 192.168.50.1/30", self.vapi.cli("show interface address"))
        features = self.vapi.cli("show interface features lo0")
        self.assertIn("ip4-vxlan-bypass", features)
        self.assertNotIn("ip6-vxlan-bypass", features)


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlanP2MP(VppTestCase):
    """VXLAN P2MP Test Case"""

    # small endpoint and remote pools, so that the tests also grow them
    extra_vpp_config = ["vxlan", "{", "endpoints", "2", "}"]
    extra_vpp_config += ["l2fib", "{", "remote-pool-size", "2", "}"]

    MAC_LOCAL = "02:82:98:00:00:01"
    MAC_A = "02:82:98:00:00:0a"
    MAC_B = "02:82:98:00:00:0b"
    MAC_P = "02:82:98:00:00:0c"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_pg_interfaces(range(3))
        for pg in cls.pg_interfaces:
            pg.admin_up()
        for pg in (cls.pg0, cls.pg2):
            pg.generate_remote_hosts(2)
            pg.config_ip4()
            pg.resolve_arp()
            pg.configure_ipv4_neighbors()
            pg.config_ip6()
            pg.resolve_ndp()

    @classmethod
    def tearDownClass(cls):
        for pg in (cls.pg0, cls.pg2):
            pg.unconfig_ip4()
            pg.unconfig_ip6()
        for pg in cls.pg_interfaces:
            pg.admin_down()
        super().tearDownClass()

    def route_via_pg0(self, dst):
        r = VppIpRoute(
            self, dst, 32, [VppRoutePath(self.pg0.remote_ip4, self.pg0.sw_if_index)]
        )
        r.add_vpp_config()
        return r

    def p2mp_tunnel(self, vni, bd_id, remotes, src=None):
        t = VppVxlanTunnel(
            self, src=src or self.pg0.local_ip4, dst=None, vni=vni, is_p2mp=True
        )
        t.add_vpp_config()
        t.admin_up()
        for r in remotes:
            self.add_endpoint(t, r)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=t.sw_if_index, bd_id=bd_id)
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.pg1.sw_if_index, bd_id=bd_id
        )
        return t

    def add_endpoint(self, t, dst, is_add=True):
        return self.vapi.vxlan_tunnel_endpoint_add_del(
            sw_if_index=t.sw_if_index, is_add=is_add, dst=dst
        ).remote_index

    def pool_grow_count(self):
        """How often the endpoint pool has grown, from its warning log"""
        return self.vapi.cli("show logging").count("endpoint pool full")

    def add_endpoints_until_pool_grows(self, t, first, last):
        """Add remote VTEPs first..last of 192.0.2.0/24, each routed via pg0,
        one at a time until adding one grows the endpoint pool. Returns the
        remotes added and their routes; the last remote is the first endpoint
        allocated after the pool grew, all others were allocated before."""
        grown = self.pool_grow_count()
        remotes, routes = [], {}
        for i in range(first, last + 1):
            r = f"192.0.2.{i}"
            routes[r] = self.route_via_pg0(r)
            self.add_endpoint(t, r)
            remotes.append(r)
            if self.pool_grow_count() > grown and len(remotes) > 1:
                return remotes, routes
            grown = self.pool_grow_count()
        self.fail(f"endpoint pool did not grow after {len(remotes)} endpoints")

    def endpoints(self, t):
        return sorted(
            str(e.dst) for e in find_vxlan_tunnel_endpoints(self, t.sw_if_index)
        )

    def vxlan_from(self, src_vtep, vni):
        return (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=src_vtep, dst=self.pg0.local_ip4)
            / UDP(sport=4789, dport=4789, chksum=0)
            / VXLAN(vni=vni, flags=0x8)
            / Ether(src="00:11:22:33:44:55", dst="00:00:00:11:22:33")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xab" * 64)
        )

    def bcast(self, flow=0):
        """A broadcast frame; flow varies the inner flow, and so the hash"""
        return (
            Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
            / IP(src=f"10.0.{flow // 250}.{flow % 250 + 1}", dst="10.0.0.255")
            / UDP(sport=1000 + flow, dport=2000)
            / Raw(b"\xab" * 64)
        )

    def test_p2mp_decap(self):
        """P2MP: packets from each remote VTEP decap to the same tunnel"""
        remote1, remote2 = self.pg0.remote_ip4, "192.0.2.1"
        self.route_via_pg0(remote2)
        t = self.p2mp_tunnel(100, 1, [remote1, remote2])

        for remote in (remote1, remote2):
            rx = self.send_and_expect(
                self.pg0, [self.vxlan_from(remote, 100)], self.pg1
            )
            self.assertEqual(rx[0][Ether].src, "00:11:22:33:44:55")

        # unknown VTEPs and deleted VTEPs are not accepted
        self.send_and_assert_no_replies(self.pg0, [self.vxlan_from("192.0.2.99", 100)])
        self.add_endpoint(t, remote2, is_add=False)
        self.send_and_assert_no_replies(self.pg0, [self.vxlan_from(remote2, 100)])

    def test_p2mp_encap_flood(self):
        """P2MP: every frame is replicated to all remote VTEPs"""
        remote1, remote2 = self.pg0.remote_ip4, "192.0.2.9"
        self.route_via_pg0(remote2)
        t = self.p2mp_tunnel(900, 9, [])

        # no remote VTEPs: nothing leaves
        self.send_and_assert_no_replies(self.pg1, [self.bcast()])

        self.add_endpoint(t, remote1)
        self.add_endpoint(t, remote2)
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0, n_rx=2)
        self.assertEqual(sorted(p[IP].dst for p in rx), sorted([remote1, remote2]))
        for p in rx:
            self.assertEqual(p[IP].src, self.pg0.local_ip4)
            self.assertEqual(self.vxlan(p).vni, 900)

    def test_p2mp_pool_grow(self):
        """P2MP: the endpoint pool grows past its startup size"""
        t = self.p2mp_tunnel(400, 4, [])
        remotes, _ = self.add_endpoints_until_pool_grows(t, 41, 70)
        self.assertEqual(sorted(self.endpoints(t)), sorted(remotes))
        self.assertIn("remote pool full", self.vapi.cli("show logging"))
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0, n_rx=len(remotes))
        self.assertEqual(sorted(p[IP].dst for p in rx), sorted(remotes))

    def test_p2mp_dump_flush(self):
        """P2MP: add, delete, dump and flush remote VTEPs"""
        remotes = ["192.0.2.31", "192.0.2.32", "192.0.2.33"]
        for r in remotes:
            self.route_via_pg0(r)
        t = self.p2mp_tunnel(500, 5, remotes)
        self.assertEqual(self.endpoints(t), remotes)

        self.add_endpoint(t, remotes[1], is_add=False)
        self.assertEqual(self.endpoints(t), [remotes[0], remotes[2]])

        # the delete moved the last VTEP into the hole; it is still found
        self.add_endpoint(t, remotes[2], is_add=False)
        self.assertEqual(self.endpoints(t), [remotes[0]])
        self.add_endpoint(t, remotes[2])
        self.assertEqual(self.endpoints(t), [remotes[0], remotes[2]])

        # show lists the remote VTEPs only with verbose
        out = self.vapi.cli("show vxlan tunnel")
        self.assertIn("endpoints 2", out)
        self.assertNotIn(f"dst {remotes[0]}", out)
        out = self.vapi.cli("show vxlan tunnel verbose")
        self.assertIn("endpoints 2", out)
        self.assertIn(f"dst {remotes[0]}", out)
        self.assertIn(f"dst {remotes[2]}", out)
        self.assertNotIn(f"dst {remotes[1]}", out)

        self.vapi.vxlan_tunnel_endpoint_flush(sw_if_index=t.sw_if_index)
        self.assertEqual(self.endpoints(t), [])
        self.send_and_assert_no_replies(self.pg1, [self.bcast()])
        self.send_and_assert_no_replies(self.pg0, [self.vxlan_from(remotes[0], 500)])

        # the CLI does the same
        self.vapi.cli(f"vxlan tunnel endpoint {t.name} dst {remotes[0]}")
        self.assertEqual(self.endpoints(t), [remotes[0]])
        self.vapi.cli(f"vxlan tunnel endpoint {t.name} flush")
        self.assertEqual(self.endpoints(t), [])

    def test_tunnel_v3_dump(self):
        """P2MP: the tunnel dump has all that is needed to create it again"""
        VppIpTable(self, 18).add_vpp_config()
        VppIpTable(self, 18, is_ip6=True).add_vpp_config()
        for src, dst, zero in (
            (self.pg0.local_ip4, "192.0.2.121", "0.0.0.0"),
            (self.pg0.local_ip6, "2001:db8:1::121", "::"),
        ):
            for i, (is_p2mp, is_l3) in enumerate(
                ((False, False), (False, True), (True, False), (True, True))
            ):
                with self.subTest(src=src, is_p2mp=is_p2mp, is_l3=is_l3):
                    # no remote VTEPs
                    t = VppVxlanTunnel(
                        self,
                        src=src,
                        dst=None if is_p2mp else dst,
                        vni=1800 + i,
                        src_port=4800,
                        dst_port=4801,
                        encap_vrf_id=18,
                        instance=1800 + i,
                        is_l3=is_l3,
                        is_p2mp=is_p2mp,
                    )
                    t.add_vpp_config()
                    (d,) = self.vapi.vxlan_tunnel_v3_dump(sw_if_index=t.sw_if_index)
                    self.assertEqual(d.sw_if_index, t.sw_if_index)
                    self.assertEqual(d.is_p2mp, is_p2mp)
                    self.assertEqual(d.is_l3, is_l3)
                    self.assertEqual(str(d.src_address), src)
                    self.assertEqual(str(d.dst_address), zero if is_p2mp else dst)
                    self.assertEqual((d.src_port, d.dst_port), (4800, 4801))
                    self.assertEqual((d.vni, d.instance), (1800 + i, 1800 + i))
                    self.assertEqual(d.encap_vrf_id, 18)
                    self.assertEqual(d.mcast_sw_if_index, INVALID_INDEX)
                    self.assertIn(
                        t.sw_if_index,
                        [e.sw_if_index for e in self.vapi.vxlan_tunnel_v3_dump()],
                    )

                    # clients of the old dumps do not know P2MP tunnels
                    for dump in (
                        self.vapi.vxlan_tunnel_dump,
                        self.vapi.vxlan_tunnel_v2_dump,
                    ):
                        for sw_if_index in (t.sw_if_index, INVALID_INDEX):
                            found = [e.sw_if_index for e in dump(sw_if_index)]
                            self.assertEqual(t.sw_if_index in found, not is_p2mp)
                    t.remove_vpp_config()

        # not a tunnel
        dump = self.vapi.vxlan_tunnel_v3_dump(sw_if_index=self.pg0.sw_if_index)
        self.assertEqual(len(dump), 0)

    def test_p2mp_errors(self):
        """P2MP: invalid remote VTEPs are refused"""
        remote = self.pg0.remote_ip4
        t = self.p2mp_tunnel(1000, 10, [remote])
        p2p = VppVxlanTunnel(self, src=self.pg0.local_ip4, dst="192.0.2.101", vni=1000)
        p2p.add_vpp_config()

        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, remote)  # duplicate
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, "192.0.2.102", is_add=False)  # unknown
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, "239.1.1.1")  # multicast
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, self.pg0.local_ip4)  # our own address
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, "fd00::1")  # address family
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(t, "192.0.2.101")  # VTEP of the P2P tunnel
        with self.vapi.assert_negative_api_retval():
            self.add_endpoint(p2p, "192.0.2.102")  # not a P2MP tunnel
        with self.vapi.assert_negative_api_retval():
            self.vapi.vxlan_tunnel_endpoint_flush(sw_if_index=p2p.sw_if_index)
        self.assertEqual(self.endpoints(t), [remote])

    def test_p2mp_delete_p2p(self):
        """P2MP: a P2P delete with the address of a remote VTEP is refused"""
        for src, remote in (
            (self.pg0.local_ip4, "192.0.2.111"),
            (self.pg0.local_ip6, "2001:db8:1::111"),
        ):
            t = self.p2mp_tunnel(1700, 17, [remote], src=src)
            with self.vapi.assert_negative_api_retval():
                self.vapi.vxlan_add_del_tunnel_v3(
                    is_add=0, src_address=src, dst_address=remote, vni=1700
                )
            self.assertTrue(t.query_vpp_config())
            self.assertEqual(self.endpoints(t), [remote])

    def route_via(self, dst, pg):
        ip6 = ":" in dst
        r = VppIpRoute(
            self,
            dst,
            128 if ip6 else 32,
            [VppRoutePath(pg.remote_ip6 if ip6 else pg.remote_ip4, pg.sw_if_index)],
        )
        r.add_vpp_config()
        return r

    def underlays(self, n):
        """For IPv4 and IPv6: the local VTEP address, two remote VTEPs routed
        via pg0, and a number for the VNI and the bridge domain"""
        first = 201 + 2 * (n % 20)
        res = []
        for i, (src, net) in enumerate(
            ((self.pg0.local_ip4, "192.0.2."), (self.pg0.local_ip6, "2001:db8:1::"))
        ):
            vteps = [f"{net}{first}", f"{net}{first + 1}"]
            for v in vteps:
                self.route_via(v, self.pg0)
            res.append((src, vteps, 100 * n + i))
        return res

    def frame(self, dst, src=None):
        return (
            Ether(src=src or self.MAC_LOCAL, dst=dst)
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xab" * 64)
        )

    def from_vtep(self, vtep, vni, src, dst=MAC_LOCAL):
        """A frame that a remote VTEP sends to us"""
        if ":" in vtep:
            ip = IPv6(src=vtep, dst=self.pg0.local_ip6)
        else:
            ip = IP(src=vtep, dst=self.pg0.local_ip4)
        return (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / ip
            / UDP(sport=4789, dport=4789)
            / VXLAN(vni=vni, flags=0x8)
            / self.frame(dst, src)
        )

    @staticmethod
    def vxlan(p):
        # the source port is a hash, and scapy takes some for other protocols
        return VXLAN(bytes(p[UDP].payload))

    def assert_sent_to(self, mac, vteps):
        """A frame from pg1 to this MAC goes to exactly these VTEPs"""
        rx = self.send_and_expect(
            self.pg1, [self.frame(mac)], self.pg0, n_rx=len(vteps)
        )
        self.assertEqual(
            sorted(p[IPv6].dst if IPv6 in p else p[IP].dst for p in rx), sorted(vteps)
        )
        for p in rx:
            self.assert_packet_checksums_valid(p)
            self.assertEqual(self.vxlan(p)[Ether].dst, mac)

    def add_mac(self, mac, bd_id, remote_index):
        self.vapi.l2fib_add_del_v2(
            mac=mac, bd_id=bd_id, remote_index=remote_index, static_mac=1, is_add=1
        )

    def macs(self, bd_id):
        """MAC to (sw_if_index, remote_index)"""
        return {
            str(e.mac): (e.sw_if_index, e.remote_index)
            for e in self.vapi.l2_fib_table_v2_dump(bd_id=bd_id)
        }

    def wait_mac_gone(self, mac, bd_id):
        for _ in range(50):
            if mac not in self.macs(bd_id):
                return
            self.sleep(0.1)
        self.fail(f"{mac} is still in the L2FIB")

    def encap_counter(self, src, name):
        af = 6 if ":" in src else 4
        return self.statistics.get_err_counter(f"/err/vxlan{af}-p2mp-encap/{name}")

    def test_p2mp_unicast(self):
        """P2MP: a static MAC behind a remote VTEP is sent to that VTEP only"""
        for src, (a, b), n in self.underlays(21):
            t = self.p2mp_tunnel(n, n, [], src=src)
            ra, rb = self.add_endpoint(t, a), self.add_endpoint(t, b)
            dump = find_vxlan_tunnel_endpoints(self, t.sw_if_index)
            self.assertEqual({str(e.dst): e.remote_index for e in dump}, {a: ra, b: rb})
            self.add_mac(self.MAC_A, n, ra)
            self.add_mac(self.MAC_B, n, rb)

            unicast = self.encap_counter(src, "unicast")
            self.assert_sent_to(self.MAC_A, [a])
            self.assert_sent_to(self.MAC_B, [b])
            self.assertEqual(self.encap_counter(src, "unicast"), unicast + 2)
            self.assert_sent_to(self.MAC_P, [a, b])
            self.assertEqual(self.encap_counter(src, "unicast"), unicast + 2)

            # provisioned MACs survive an interface flush
            self.vapi.l2fib_flush_int(sw_if_index=t.sw_if_index)
            self.sleep(0.2)
            self.assert_sent_to(self.MAC_A, [a])
            self.assertIn(f"{t.name}@{ra} ({a})", self.vapi.cli("show l2fib all"))
            out = self.vapi.cli(f"show l2fib remote {ra}")
            self.assertIn(f"{t.name}@{ra} ({a})", out)
            self.assertIn(self.MAC_A, out)

    def test_p2mp_tx_counter(self):
        """P2MP: TX counters add up with unicast, flood and two tunnels"""
        for src, (a, b), n in self.underlays(28):
            t1 = self.p2mp_tunnel(n, n, [], src=src)
            ra = self.add_endpoint(t1, a)
            self.add_endpoint(t1, b)
            t2 = self.p2mp_tunnel(n + 50, n, [a], src=src)
            self.add_mac(self.MAC_A, n, ra)
            uc, bc = self.frame(self.MAC_A), self.frame("ff:ff:ff:ff:ff:ff")
            tx = [t.get_tx_stats() for t in (t1, t2)]
            # unicast to a; broadcast to a and b on t1 and to a on t2
            self.send_and_expect(
                self.pg1, [uc, bc, uc, uc, uc, uc, bc] * 5, self.pg0, n_rx=55
            )
            self.assertEqual(t1.get_tx_stats() - tx[0], 45)
            self.assertEqual(t2.get_tx_stats() - tx[1], 10)

    def test_p2mp_learn(self):
        """P2MP: MACs are learned behind the VTEP they come from, and move"""
        for src, (a, b), n in self.underlays(22):
            t = self.p2mp_tunnel(n, n, [], src=src)
            ra, rb = self.add_endpoint(t, a), self.add_endpoint(t, b)

            self.vapi.cli("clear trace")
            self.send_and_expect(
                self.pg0, [self.from_vtep(a, n, self.MAC_A)] * 5, self.pg1
            )
            self.assertIn(
                f"VXLAN P2MP decap from {t.name}@{ra} vni {n} src {a} ",
                self.vapi.cli("show trace"),
            )
            self.assertEqual(self.macs(n)[self.MAC_A], (t.sw_if_index, ra))
            self.assert_sent_to(self.MAC_A, [a])
            self.assertIn(
                f"VXLAN P2MP encap to {t.name}@{ra} vni {n} dst {a} unicast",
                self.vapi.cli("show trace"),
            )
            self.assert_sent_to(self.MAC_B, [a, b])
            trace = self.vapi.cli("show trace")
            for r, dst in ((ra, a), (rb, b)):
                self.assertIn(f"{t.name}@{r} vni {n} dst {dst} flood", trace)

            # the MAC moves to the other VTEP
            self.send_and_expect(
                self.pg0, [self.from_vtep(b, n, self.MAC_A)] * 5, self.pg1
            )
            self.assertEqual(self.macs(n)[self.MAC_A], (t.sw_if_index, rb))
            self.assert_sent_to(self.MAC_A, [b])

            # split horizon: nothing goes from one VTEP to another
            self.send_and_assert_no_replies(
                self.pg0, [self.from_vtep(a, n, self.MAC_B, dst=self.MAC_A)] * 5
            )

    def test_p2mp_decap_shared_vtep(self):
        """P2MP: one VTEP on three tunnels decaps to the right tunnel and remote"""
        for src, (a, _), n in self.underlays(29):
            vnis = [10 * n + i for i in range(3)]
            tunnels = [self.p2mp_tunnel(v, v, [], src=src) for v in vnis]
            remotes = [self.add_endpoint(t, a) for t in tunnels]
            self.assertEqual(len(set(remotes)), len(tunnels))

            # the same MAC from every VNI, interleaved; pg1 is in the last BD
            rx = [t.get_rx_stats() for t in tunnels]
            self.send_and_expect(
                self.pg0,
                [self.from_vtep(a, v, self.MAC_A) for v in vnis] * 3,
                self.pg1,
                n_rx=3,
            )
            for t, r, v, before in zip(tunnels, remotes, vnis, rx):
                self.assertEqual(t.get_rx_stats() - before, 3)
                self.assertEqual(self.macs(v), {self.MAC_A: (t.sw_if_index, r)})

    def test_p2mp_vtep_delete(self):
        """P2MP: MACs behind a deleted VTEP flood, and do not come back"""
        for src, (a, b), n in self.underlays(23):
            t = self.p2mp_tunnel(n, n, [], src=src)
            ra = self.add_endpoint(t, a)
            self.add_endpoint(t, b)
            self.add_mac(self.MAC_A, n, ra)
            self.send_and_expect(self.pg0, [self.from_vtep(a, n, self.MAC_P)], self.pg1)
            self.assert_sent_to(self.MAC_P, [a])

            self.assertEqual(self.add_endpoint(t, a, is_add=False), INVALID_INDEX)
            self.assert_sent_to(self.MAC_A, [b])
            self.assert_sent_to(self.MAC_P, [b])
            ra = self.add_endpoint(t, a)
            self.assert_sent_to(self.MAC_A, [a, b])
            self.wait_mac_gone(self.MAC_A, n)
            self.wait_mac_gone(self.MAC_P, n)
            self.add_mac(self.MAC_A, n, ra)
            self.assert_sent_to(self.MAC_A, [a])

            # a tunnel delete frees all its remotes
            t.remove_vpp_config()
            self.wait_mac_gone(self.MAC_A, n)

    def stream(self, name, pg, pkt, worker):
        """Send a packet over and over, until the stream is deleted"""
        pcap = f"{self.tempdir}/{name}.pcap"
        wrpcap(pcap, [pkt])
        n = self.get_vpp_worker_count()
        self.vapi.cli(
            f"packet-generator new name {name} pcap {pcap} source {pg.name} "
            "limit 1000000000 " + (f"worker {worker % n}" if n else "rate 2e4")
        )
        self.vapi.cli(f"packet-generator enable-stream {name}")

    def test_p2mp_vtep_churn(self):
        """P2MP: add and delete a VTEP while it sends and receives frames"""
        # pg2 only gets frames for the VTEP that comes and goes, and multicast
        self.vapi.collect_detailed_interface_stats(
            sw_if_index=self.pg2.sw_if_index, enable_disable=1
        )

        def pg2_tx():
            c = self.statistics["/if/tx-unicast"]
            return c[:, self.pg2.sw_if_index].sum_packets()

        tx_start = pg2_tx()
        for src, (a, b), n in self.underlays(24):
            b = b.replace("192.0.2.", "198.51.100.").replace("db8:1:", "db8:2:")
            self.route_via(b, self.pg2)
            t = self.p2mp_tunnel(n, n, [a], src=src)
            names = ["unicast", "flooded", "invalid-remote"]
            before = [self.encap_counter(src, c) for c in names]
            decap = (
                f"/err/vxlan{6 if ':' in src else 4}-input/good packets decapsulated"
            )
            decapped = self.statistics.get_err_counter(decap)
            # MAC_B is provisioned, MAC_P is learned from the VTEP
            self.stream("to_b", self.pg1, self.frame(self.MAC_B), 0)
            self.stream("to_p", self.pg1, self.frame(self.MAC_P), 0)
            self.stream("from_p", self.pg0, self.from_vtep(b, n, self.MAC_P), 1)
            try:
                for i in range(100):
                    self.add_mac(self.MAC_B, n, self.add_endpoint(t, b))
                    self.sleep(0.002)
                    if i % 10 == 9:
                        self.vapi.vxlan_tunnel_endpoint_flush(sw_if_index=t.sw_if_index)
                        self.add_endpoint(t, a)
                    else:
                        self.add_endpoint(t, b, is_add=False)
                    tx = pg2_tx()
                    self.sleep(0.002)
                    self.assertEqual(pg2_tx(), tx)
                    if i == 50:
                        self.wait_mac_gone(self.MAC_P, n)
            finally:
                for name in ("to_b", "to_p", "from_p"):
                    self.vapi.cli(f"packet-generator disable-stream {name}")
                    self.vapi.cli(f"packet-generator delete {name}")
            unicast, flooded, invalid = [
                self.encap_counter(src, c) - v for c, v in zip(names, before)
            ]
            self.assertGreater(unicast, 0)
            self.assertGreater(flooded, 0)
            self.assertEqual(invalid, 0)
            self.assertGreater(self.statistics.get_err_counter(decap), decapped)
        self.assertGreater(pg2_tx(), tx_start)

    def test_p2mp_invalid_remote(self):
        """P2MP: a frame for an endpoint that does not exist is dropped"""
        for src, (a, _), n in self.underlays(25):
            t = self.p2mp_tunnel(n, n, [a], src=src)
            bad = int(self.vapi.cli(f"test l2fib remote add {t.name} opaque 999999"))
            self.add_mac(self.MAC_A, n, bad)
            before = self.encap_counter(src, "invalid-remote")
            self.send_and_assert_no_replies(self.pg1, [self.frame(self.MAC_A)])
            self.assertEqual(self.encap_counter(src, "invalid-remote"), before + 1)
            self.vapi.cli(f"test l2fib remote del {bad}")

    def test_p2mp_mixed_bd(self):
        """P2MP: P2P and P2MP tunnels in one bridge domain"""
        for src, (a, b), n in self.underlays(26):
            t = self.p2mp_tunnel(n, n, [a], src=src)
            p2p = VppVxlanTunnel(self, src=src, dst=b, vni=n)
            p2p.add_vpp_config()
            p2p.admin_up()
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=p2p.sw_if_index, bd_id=n
            )
            self.assert_sent_to(self.MAC_P, [a, b])
            for vtep, mac in ((a, self.MAC_A), (b, self.MAC_B)):
                # the other tunnel gets a flooded copy
                self.pg_send(self.pg0, [self.from_vtep(vtep, n, mac)])
                self.pg1.get_capture(1)
            macs = self.macs(n)
            self.assertEqual(macs[self.MAC_A][0], t.sw_if_index)
            self.assertNotEqual(macs[self.MAC_A][1], INVALID_INDEX)
            self.assertEqual(macs[self.MAC_B], (p2p.sw_if_index, INVALID_INDEX))
            self.assert_sent_to(self.MAC_A, [a])
            self.assert_sent_to(self.MAC_B, [b])

    def test_p2mp_l3_xconnect(self):
        """P2MP: routed and cross-connected frames go to all remote VTEPs"""
        for src, vteps, n in self.underlays(27):
            t = self.p2mp_tunnel(n, n, vteps, src=src)
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=t.sw_if_index, bd_id=n, enable=0
            )
            net = f"203.0.{n % 100}"
            self.vapi.sw_interface_add_del_address(
                sw_if_index=t.sw_if_index, prefix=f"{net}.1/24"
            )
            VppNeighbor(self, t.sw_if_index, self.MAC_A, f"{net}.2").add_vpp_config()
            p = (
                Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
                / IP(src=self.pg2.remote_ip4, dst=f"{net}.2")
                / UDP(sport=1000, dport=2000)
                / Raw(b"\xab" * 64)
            )
            rx = self.send_and_expect(self.pg2, [p], self.pg0, n_rx=2)
            for p in rx:
                self.assertEqual(self.vxlan(p)[Ether].dst, self.MAC_A)

            # from a bridge domain straight to xconnect would keep its features
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=self.pg1.sw_if_index, bd_id=n, enable=0
            )
            for i, o in ((self.pg1, t), (t, self.pg1)):
                self.vapi.sw_interface_set_l2_xconnect(
                    i.sw_if_index, o.sw_if_index, enable=1
                )
            self.assert_sent_to(self.MAC_A, vteps)
            self.send_and_expect(
                self.pg0, [self.from_vtep(vteps[0], n, self.MAC_A)], self.pg1
            )
            for i in (self.pg1, t):
                self.vapi.sw_interface_set_l2_xconnect(
                    i.sw_if_index, i.sw_if_index, enable=0
                )

    def test_p2mp_route_change(self):
        """P2MP: each remote VTEP follows its own route"""
        remote1, remote2 = "192.0.2.71", "192.0.2.72"
        r1 = self.route_via_pg0(remote1)
        r2 = self.route_via_pg0(remote2)
        self.p2mp_tunnel(700, 7, [remote1, remote2])

        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0, n_rx=2)
        self.assertEqual(sorted(p[IP].dst for p in rx), [remote1, remote2])

        # withdraw remote2: only its copy is dropped
        r2.remove_vpp_config()
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0)
        self.assertEqual([p[IP].dst for p in rx], [remote1])

        # move remote1 to pg2: its copy follows the route
        r1.remove_vpp_config()
        VppIpRoute(
            self, remote1, 32, [VppRoutePath(self.pg2.remote_ip4, self.pg2.sw_if_index)]
        ).add_vpp_config()
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2)
        self.assertEqual(rx[0][IP].dst, remote1)

        # restore remote2
        r2.add_vpp_config()
        self.send_and_expect(self.pg1, [self.bcast()], self.pg0)

    def test_p2mp_restack_recursive(self):
        """P2MP: a remote VTEP follows a change of its recursive next hop"""
        remote, via = "192.0.2.81", "198.51.100.1"
        VppIpRoute(self, remote, 32, [VppRoutePath(via, 0xFFFFFFFF)]).add_vpp_config()
        rv = self.route_via_pg0(via)
        self.p2mp_tunnel(1100, 11, [remote])
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0)
        self.assertEqual(rx[0][IP].dst, remote)

        rv.modify([VppRoutePath(self.pg2.remote_ip4, self.pg2.sw_if_index)])
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2)
        self.assertEqual(rx[0][IP].dst, remote)
        self.pg0.assert_nothing_captured()

    def test_p2mp_restack_ecmp(self):
        """P2MP: a remote VTEP load-balances over an ECMP route"""
        remote = "192.0.2.82"
        r = self.route_via_pg0(remote)
        self.p2mp_tunnel(1200, 12, [remote])
        self.send_and_expect(self.pg1, [self.bcast()], self.pg0)

        r.modify(
            [
                VppRoutePath(self.pg0.remote_ip4, self.pg0.sw_if_index),
                VppRoutePath(self.pg2.remote_ip4, self.pg2.sw_if_index),
            ]
        )
        pkts = [self.bcast(i) for i in range(200)]
        rxs = self.send_and_expect_load_balancing(self.pg1, pkts, [self.pg0, self.pg2])
        self.assertEqual(sum(len(rx) for rx in rxs), len(pkts))
        for rx in rxs:
            for p in rx:
                self.assertEqual(p[IP].dst, remote)

    def test_p2mp_restack_neighbor(self):
        """P2MP: a remote VTEP follows a MAC change of its next hop"""
        remote = "192.0.2.83"
        nh = self.pg2.remote_hosts[1]
        VppIpRoute(
            self, remote, 32, [VppRoutePath(nh.ip4, self.pg2.sw_if_index)]
        ).add_vpp_config()
        self.p2mp_tunnel(1300, 13, [remote])
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2)
        self.assertEqual(rx[0][Ether].dst, nh.mac)

        new_mac = "00:00:5e:00:53:01"
        VppNeighbor(self, self.pg2.sw_if_index, new_mac, nh.ip4).add_vpp_config()
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2)
        self.assertEqual(rx[0][Ether].dst, new_mac)

    def test_p2mp_restack_pool_grow(self):
        """P2MP: remote VTEPs added before and after pool growth follow routes"""
        t = self.p2mp_tunnel(1400, 14, [])
        remotes, routes = self.add_endpoints_until_pool_grows(t, 160, 191)
        self.send_and_expect(self.pg1, [self.bcast()], self.pg0, n_rx=len(remotes))

        moved = [remotes[0], remotes[-1]]
        for r in moved:
            routes[r].modify([VppRoutePath(self.pg2.remote_ip4, self.pg2.sw_if_index)])
        self.pg_send(self.pg1, [self.bcast()])
        rx0 = self.pg0.get_capture(len(remotes) - len(moved))
        rx2 = self.pg2.get_capture(len(moved))
        self.assertEqual(sorted(p[IP].dst for p in rx2), sorted(moved))
        self.assertEqual(sorted(p[IP].dst for p in rx0), sorted(remotes[1:-1]))

    def test_p2mp_restack_shared_dst(self):
        """P2MP: the same remote VTEP on two tunnels follows the route on both"""
        remote = "192.0.2.84"
        r = self.route_via_pg0(remote)
        self.p2mp_tunnel(1500, 15, [remote])
        t2 = VppVxlanTunnel(
            self, src=self.pg0.local_ip4, dst=None, vni=1501, is_p2mp=True
        )
        t2.add_vpp_config()
        t2.admin_up()
        self.add_endpoint(t2, remote)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=t2.sw_if_index, bd_id=15)
        self.send_and_expect(self.pg1, [self.bcast()], self.pg0, n_rx=2)

        r.modify([VppRoutePath(self.pg2.remote_ip4, self.pg2.sw_if_index)])
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2, n_rx=2)
        self.assertEqual(sorted(self.vxlan(p).vni for p in rx), [1500, 1501])

    def test_p2mp_restack_ip6(self):
        """P2MP: a remote VTEP over an IPv6 underlay follows its route"""
        remote = "2001:db8:1::81"
        r = VppIpRoute(
            self, remote, 128, [VppRoutePath(self.pg0.remote_ip6, self.pg0.sw_if_index)]
        )
        r.add_vpp_config()
        self.p2mp_tunnel(1600, 16, [remote], src=self.pg0.local_ip6)
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg0)
        self.assertEqual(rx[0][IPv6].dst, remote)

        r.modify([VppRoutePath(self.pg2.remote_ip6, self.pg2.sw_if_index)])
        rx = self.send_and_expect(self.pg1, [self.bcast()], self.pg2)
        self.assertEqual(rx[0][IPv6].dst, remote)

        r.remove_vpp_config()
        self.send_and_assert_no_replies(self.pg1, [self.bcast()])
        r.add_vpp_config()
        self.send_and_expect(self.pg1, [self.bcast()], self.pg2)


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestVxlanP2MPNoBuffers(VppTestCase):
    """VXLAN P2MP without enough buffers"""

    # fewer buffers than the copies of one burst
    extra_vpp_config = ["buffers", "{", "buffers-per-numa", "1024", "}"]

    N_FRAMES = 200
    N_VTEPS = 11

    def setUp(self):
        super().setUp()
        self.create_pg_interfaces(range(2))
        for pg in self.pg_interfaces:
            pg.admin_up()
        self.pg0.config_ip4()
        self.pg0.resolve_arp()
        self.pg0.config_ip6()
        self.pg0.resolve_ndp()

    def tearDown(self):
        self.pg0.unconfig_ip4()
        self.pg0.unconfig_ip6()
        for pg in self.pg_interfaces:
            pg.admin_down()
        super().tearDown()

    def flood(self, node, n_frames):
        """Flood from pg1, return the replicas received and those counted
        as failed"""
        p = (
            Ether(src="02:82:98:00:00:01", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="10.0.0.1", dst="10.0.0.255")
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xab" * 64)
        )
        counters = [f"/err/{node}/{c}" for c in ("flooded", "replication-failed")]
        before = [self.statistics.get_err_counter(c) for c in counters]
        self.pg_send(self.pg1, [p] * n_frames)

        # any number of replicas may be missing
        capture = self.pg0._get_capture()
        received = len(capture) if capture else 0
        flooded, failed = [
            self.statistics.get_err_counter(c) - v for c, v in zip(counters, before)
        ]
        self.logger.info(f"{node}: {received} replicas received, {failed} failed")
        self.assertEqual(flooded, n_frames)
        return received, failed

    def test_p2mp_flood_no_buffers(self):
        """P2MP: count the replicas there are no buffers for"""
        for node, bd_id, src, nh, net, plen in (
            (
                "vxlan4-p2mp-encap",
                1,
                self.pg0.local_ip4,
                self.pg0.remote_ip4,
                "192.0.2.",
                32,
            ),
            (
                "vxlan6-p2mp-encap",
                2,
                self.pg0.local_ip6,
                self.pg0.remote_ip6,
                "2001:db8:1::",
                128,
            ),
        ):
            with self.subTest(node=node):
                t = VppVxlanTunnel(self, src=src, dst=None, vni=bd_id, is_p2mp=True)
                t.add_vpp_config()
                t.admin_up()
                for i in range(1, self.N_VTEPS + 1):
                    VppIpRoute(
                        self,
                        f"{net}{i}",
                        plen,
                        [VppRoutePath(nh, self.pg0.sw_if_index)],
                    ).add_vpp_config()
                    self.vapi.vxlan_tunnel_endpoint_add_del(
                        sw_if_index=t.sw_if_index, dst=f"{net}{i}"
                    )
                for i in (t, self.pg1):
                    self.vapi.sw_interface_set_l2_bridge(
                        rx_sw_if_index=i.sw_if_index, bd_id=bd_id
                    )

                received, failed = self.flood(node, 1)
                self.assertEqual(received, self.N_VTEPS)
                self.assertEqual(failed, 0)

                received, failed = self.flood(node, self.N_FRAMES)
                self.assertGreater(failed, 0)
                self.assertEqual(received + failed, self.N_FRAMES * self.N_VTEPS)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
