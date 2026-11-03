#!/usr/bin/env python3

import unittest
import zlib
from socket import inet_pton, inet_ntop, AF_INET6

from framework import VppTestCase
from asfframework import VppTestRunner

from vpp_ip import VppIpPuntRedirect
from vpp_neighbor import VppNeighbor, find_nbr
from vpp_ip_route import VppIpRoute, VppIpTable, VppRoutePath, find_route

from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.layers.inet6 import (
    IPv6,
    ipv6nh,
    ICMPv6ND_NS,
    ICMPv6ND_NA,
    ICMPv6NDOptSrcLLAddr,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptUnknown,
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
)
from scapy.utils6 import in6_ptop, in6_getnsma, in6_getnsmac


class TestNDPROXY(VppTestCase):
    """IP6 ND (mirror) Proxy Test Case"""

    @classmethod
    def setUpClass(self):
        super(TestNDPROXY, self).setUpClass()
        self.create_pg_interfaces(range(2))

    @classmethod
    def tearDownClass(self):
        super(TestNDPROXY, self).tearDownClass()

    def setUp(self):
        super(TestNDPROXY, self).setUp()
        self._pg1_unnumbered = False
        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip6()
            i.disable_ipv6_ra()

    def tearDown(self):
        super(TestNDPROXY, self).tearDown()
        if not self.vpp_dead:
            if self._pg1_unnumbered:
                self.pg1.unset_unnumbered(self.pg0.sw_if_index)
                self.pg1.config_ip6()
            for i in self.pg_interfaces:
                i.unconfig_ip6()
                i.admin_down()

    def _set_unnumbered(self) -> None:
        """Configure the mirror topology and track its cleanup."""
        self.pg1.unconfig_ip6()
        self.pg1.set_unnumbered(self.pg0.sw_if_index)
        self._pg1_unnumbered = True

    def _enable_mirror(self) -> None:
        """Enable the mirror and restore its feature state after the test."""
        self.vapi.ip6nd_proxy_enable_disable(
            sw_if_index=self.pg1.sw_if_index, is_enable=1
        )
        self.addCleanup(
            self.vapi.ip6nd_proxy_enable_disable,
            sw_if_index=self.pg1.sw_if_index,
            is_enable=0,
        )

    def _na_target(self, case: int = 0) -> str:
        """Use separate neighbor keys for each test and subcase."""
        ident = zlib.crc32(self._testMethodName.encode()) & 0xFFFF
        return f"2001:db8:99:{ident:x}::{case + 1:x}"

    def _assert_mirror_enabled(self, enabled: bool) -> None:
        """Check mirror-proxy membership on both feature arcs."""
        for arc in ["ip6-unicast", "ip6-multicast"]:
            reply = self.vapi.feature_is_enabled(
                arc_name=arc,
                feature_name=f"{arc}-nd-proxy",
                sw_if_index=self.pg1.sw_if_index,
            )
            self.assertEqual(reply.is_enabled, enabled, arc)

    def _na_packet(
        self, target: str, destination: str | None = None, **fields: int | str
    ) -> Packet:
        """Build a valid unicast NA with optional field overrides."""
        packet = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(
                src=self.pg1.remote_ip6_ll,
                dst=destination or self.pg1.local_ip6_ll,
                hlim=255,
            )
            / ICMPv6ND_NA(tgt=target)
            / ICMPv6NDOptDstLLAddr(lladdr="02:de:ad:be:ef:01")
        )
        for field, value in fields.items():
            layer, name = field.split(".")
            setattr(packet.getlayer(layer), name, value)
        return packet

    def _setup_unnumbered_mirror_topology(self) -> tuple[str, bytes, str]:
        """Configure the mirror topology and return the uplink ND addresses."""
        addr = self.pg0.remote_ip6
        nsma = in6_getnsma(inet_pton(AF_INET6, addr))
        d = inet_ntop(AF_INET6, nsma)

        self._set_unnumbered()

        return addr, nsma, d

    def _build_unicast_nd_req_from_host(self) -> Packet:
        """Build a host solicitation for the uplink peer."""
        return (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(dst=self.pg0.remote_ip6, src=self.pg1.remote_ip6_ll)
            / ICMPv6ND_NS(tgt=self.pg0.remote_ip6)
            / ICMPv6NDOptSrcLLAddr(lladdr=self.pg1.remote_mac)
        )

    def test_nd_mirror_proxy_v2_default_flags(self) -> None:
        """Interface (Mirror) Proxy ND v2 keeps default filtering behavior"""

        # Verify Interface (Mirror) Proxy ND v2 rejects unsupported flags
        with self.vapi.assert_negative_api_retval():
            self.vapi.ip6nd_proxy_enable_disable_v2(
                sw_if_index=self.pg1.sw_if_index, is_enable=1, flags=0x80
            )

        addr, nsma, d = self._setup_unnumbered_mirror_topology()

        self.vapi.ip6nd_proxy_enable_disable_v2(
            sw_if_index=self.pg1.sw_if_index, is_enable=1, flags=0
        )
        self.addCleanup(
            self.vapi.ip6nd_proxy_enable_disable_v2,
            sw_if_index=self.pg1.sw_if_index,
            is_enable=0,
            flags=0,
        )

        unicast_nd_req_from_host = self._build_unicast_nd_req_from_host()
        rx = self.send_and_expect(self.pg1, [unicast_nd_req_from_host], self.pg0)

        self.assertEqual(rx[0][Ether].src, self.pg0.local_mac)
        self.assertEqual(rx[0][Ether].dst, in6_getnsmac(nsma))
        self.assertEqual(rx[0][IPv6].src, self.pg0.local_ip6_ll)
        self.assertEqual(rx[0][IPv6].dst, d)
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertEqual(rx[0][ICMPv6ND_NS].tgt, addr)
        self.assertTrue(rx[0].haslayer(ICMPv6NDOptSrcLLAddr))
        self.assertEqual(rx[0][ICMPv6NDOptSrcLLAddr].lladdr, self.pg0.local_mac)

        self.vapi.ip6nd_proxy_enable_disable_v2(
            sw_if_index=self.pg1.sw_if_index, is_enable=0, flags=0
        )

    def test_nd_mirror_proxy_v2_all_dst(self) -> None:
        """All-dst handles NS/NA without destination routes and retains validation."""
        self._setup_unnumbered_mirror_topology()
        self._enable_mirror()
        destination = "2001:db8:ffff::1"
        target = self._na_target()
        advertisement = self._na_packet(target, destination=destination)
        self.send_and_assert_no_replies(self.pg1, advertisement)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))

        self.vapi.ip6nd_proxy_enable_disable_v2(
            sw_if_index=self.pg1.sw_if_index, is_enable=1, flags=1
        )

        unicast_nd_req_from_host = self._build_unicast_nd_req_from_host()
        unicast_nd_req_from_host[IPv6].dst = destination
        rx = self.send_and_expect(self.pg1, [unicast_nd_req_from_host], self.pg1)
        self.assertEqual(rx[0][Ether].src, self.pg1.local_mac)
        self.assertEqual(rx[0][Ether].dst, self.pg1.remote_mac)
        self.assertEqual(rx[0][IPv6].src, self.pg0.remote_ip6)
        self.assertEqual(in6_ptop(rx[0][IPv6].dst), in6_ptop(self.pg1.remote_ip6_ll))
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertEqual(rx[0][ICMPv6ND_NA].tgt, self.pg0.remote_ip6)
        self.assertEqual(rx[0][ICMPv6ND_NA].O, 0)
        self.assertTrue(rx[0].haslayer(ICMPv6NDOptDstLLAddr))
        self.assertEqual(rx[0][ICMPv6NDOptDstLLAddr].lladdr, self.pg1.local_mac)
        self._assert_na_checksum(rx[0])

        self.send_and_assert_no_replies(self.pg1, advertisement)
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.assertFalse(find_route(self, target, 128))

        source = self._na_target(1)
        invalid_ns = self._ns_packet(self.pg0.remote_ip6, source=source)
        invalid_ns[IPv6].dst = destination
        invalid_ns[IPv6].hlim = 64
        self.send_and_assert_no_replies(self.pg1, invalid_ns)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, source))

        target = self._na_target(2)
        invalid_na = self._na_packet(target, destination=destination)
        invalid_na[ICMPv6ND_NA].cksum = 0
        self.send_and_assert_no_replies(self.pg1, invalid_na)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))

    def test_nd_mirror_proxy_configuration(self) -> None:
        """API/CLI mode updates are idempotent and invalid CLI leaves state intact."""
        self._enable_mirror()
        destination = "2001:db8:ffff::1"
        for index, flags in enumerate([1, 1, 0]):
            with self.subTest(flags=flags):
                self.vapi.ip6nd_proxy_enable_disable_v2(
                    sw_if_index=self.pg1.sw_if_index, is_enable=1, flags=flags
                )
                self._assert_mirror_enabled(True)
                target = self._na_target(index)
                self.send_and_assert_no_replies(
                    self.pg1, self._na_packet(target, destination=destination)
                )
                self.assertEqual(
                    find_nbr(self, self.pg1.sw_if_index, target), bool(flags)
                )
        self.vapi.ip6nd_proxy_enable_disable(
            sw_if_index=self.pg1.sw_if_index, is_enable=0
        )
        self._assert_mirror_enabled(False)

        command = f"set interface ip6-nd proxy {self.pg1.name}"
        self.vapi.cli(f"{command} all-dst enable")
        for suffix, error in [
            ("", "specify enable or disable"),
            ("all-dst", "specify enable or disable"),
            ("enable all-dst invalid", "unknown input"),
        ]:
            with self.subTest(suffix=suffix):
                reply = self.vapi.cli_return_response(f"{command} {suffix}")
                self.assertNotEqual(reply.retval, 0)
                self.assertIn(error, reply.reply)
                self._assert_mirror_enabled(True)
        target = self._na_target(3)
        self.send_and_assert_no_replies(
            self.pg1, self._na_packet(target, destination=destination)
        )
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.vapi.cli(f"{command} enable")
        target = self._na_target(4)
        self.send_and_assert_no_replies(
            self.pg1, self._na_packet(target, destination=destination)
        )
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))
        self.vapi.cli(f"{command} enable all-dst")
        self.send_and_assert_no_replies(
            self.pg1, self._na_packet(target, destination=destination)
        )
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.vapi.cli(f"{command} disable all-dst")
        self._assert_mirror_enabled(False)
        self.vapi.cli(f"{command} disable")
        self._assert_mirror_enabled(False)

        for _ in range(2):
            self.vapi.ip6nd_proxy_enable_disable(
                sw_if_index=self.pg1.sw_if_index, is_enable=1
            )
        self.vapi.ip6nd_proxy_enable_disable(
            sw_if_index=self.pg1.sw_if_index, is_enable=0
        )
        self._assert_mirror_enabled(False)

    def test_nd_mirror_proxy(self):
        """Interface (Mirror) Proxy ND"""

        #
        # When VPP has an interface whose address is also applied to a TAP
        # interface on the host, then VPP's TAP interface will be unnumbered
        # to the 'real' interface and do proxy ND from the host.
        # the curious aspect of this setup is that ND requests from the host
        # will come from the VPP's own address.
        #
        addr = self.pg0.remote_ip6
        nsma = in6_getnsma(inet_pton(AF_INET6, addr))
        d = inet_ntop(AF_INET6, nsma)

        # Make pg1 un-numbered to pg0
        #
        self._set_unnumbered()

        #
        # Enable ND proxy on pg1
        #
        self._enable_mirror()
        #
        # Send the ND request with an originating address that
        # is VPP's own address
        #
        nd_req_from_host = (
            Ether(src=self.pg1.remote_mac, dst=in6_getnsmac(nsma))
            / IPv6(dst=d, src=self.pg0.local_ip6)
            / ICMPv6ND_NS(tgt=addr)
            / ICMPv6NDOptSrcLLAddr(lladdr=self.pg1.remote_mac)
        )

        rx = self.send_and_expect(self.pg1, [nd_req_from_host], self.pg1)
        self.assertEqual(rx[0][Ether].src, self.pg1.local_mac)
        self.assertEqual(rx[0][Ether].dst, self.pg1.remote_mac)
        self.assertEqual(rx[0][IPv6].src, self.pg0.remote_ip6)
        self.assertEqual(rx[0][IPv6].dst, self.pg0.local_ip6)
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertEqual(rx[0][ICMPv6ND_NA].tgt, self.pg0.remote_ip6)
        self.assertTrue(rx[0].haslayer(ICMPv6NDOptDstLLAddr))
        self.assertEqual(rx[0][ICMPv6NDOptDstLLAddr].lladdr, self.pg1.local_mac)

        #
        # Send the unicast ND request
        #
        unicast_nd_req_from_host = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(dst=self.pg0.remote_ip6, src=self.pg1.remote_ip6_ll)
            / ICMPv6ND_NS(tgt=self.pg0.remote_ip6)
            / ICMPv6NDOptSrcLLAddr(lladdr=self.pg1.remote_mac)
        )

        rx = self.send_and_expect(self.pg1, [unicast_nd_req_from_host], self.pg0)
        self.assertEqual(rx[0][Ether].src, self.pg0.local_mac)
        self.assertEqual(rx[0][Ether].dst, in6_getnsmac(nsma))
        self.assertEqual(rx[0][IPv6].src, self.pg0.local_ip6_ll)
        self.assertEqual(rx[0][IPv6].dst, d)
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertEqual(rx[0][ICMPv6ND_NS].tgt, self.pg0.remote_ip6)
        self.assertTrue(rx[0].haslayer(ICMPv6NDOptSrcLLAddr))
        self.assertEqual(rx[0][ICMPv6NDOptSrcLLAddr].lladdr, self.pg0.local_mac)

        # Resolve the NDs on the uplink
        self.pg0.resolve_ndp()

        #
        # Again send the unicast ND request, this time dst address should be
        # in local cache
        #
        rx = self.send_and_expect(self.pg1, [unicast_nd_req_from_host], self.pg1)
        self.assertEqual(rx[0][Ether].src, self.pg1.local_mac)
        self.assertEqual(rx[0][Ether].dst, self.pg1.remote_mac)
        self.assertEqual(rx[0][IPv6].src, self.pg0.remote_ip6)
        self.assertEqual(in6_ptop(rx[0][IPv6].dst), in6_ptop(self.pg1.remote_ip6_ll))
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertEqual(rx[0][ICMPv6ND_NA].tgt, self.pg0.remote_ip6)
        self.assertTrue(rx[0].haslayer(ICMPv6NDOptDstLLAddr))
        self.assertEqual(rx[0][ICMPv6NDOptDstLLAddr].lladdr, self.pg1.local_mac)

        #
        # Send the Echo Request from host to remote (of uplink)
        #
        id = self.pg1.sw_if_index
        seq = 0x1
        echo_request = (
            Ether(dst=self.pg1.local_mac, src=self.pg1.remote_mac)
            / IPv6(dst=self.pg0.remote_ip6, src=self.pg0.local_ip6)
            / ICMPv6EchoRequest(seq=seq, id=id)
        )

        rx = self.send_and_expect(self.pg1, [echo_request], self.pg0)
        self.assertEqual(rx[0][Ether].src, self.pg0.local_mac)
        self.assertEqual(rx[0][Ether].dst, self.pg0.remote_mac)
        self.assertEqual(rx[0][IPv6].src, self.pg0.local_ip6)
        self.assertEqual(rx[0][IPv6].dst, self.pg0.remote_ip6)
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertTrue(rx[0].haslayer(ICMPv6EchoRequest))
        self.assertEqual(rx[0][ICMPv6EchoRequest].id, id)
        self.assertEqual(rx[0][ICMPv6EchoRequest].seq, seq)

        #
        # setup a punt redirect so packets from the uplink go to the tap
        #
        redirect = VppIpPuntRedirect(
            self, self.pg0.sw_if_index, self.pg1.sw_if_index, self.pg0.local_ip6
        )
        redirect.add_vpp_config()

        echo_reply = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IPv6(dst=self.pg0.local_ip6, src=self.pg0.remote_ip6)
            / ICMPv6EchoReply(seq=1, id=id)
        )

        rx = self.send_and_expect(self.pg0, [echo_reply], self.pg1)
        self.assertEqual(rx[0][Ether].src, self.pg1.local_mac)
        self.assertEqual(rx[0][Ether].dst, self.pg1.remote_mac)
        self.assertEqual(rx[0][IPv6].src, self.pg0.remote_ip6)
        self.assertEqual(rx[0][IPv6].dst, self.pg0.local_ip6)
        self.assertEqual(ipv6nh[rx[0][IPv6].nh], "ICMPv6")
        self.assertTrue(rx[0].haslayer(ICMPv6EchoReply))
        self.assertEqual(rx[0][ICMPv6EchoReply].id, id)
        self.assertEqual(rx[0][ICMPv6EchoReply].seq, seq)

        #
        # cleanup
        #
        self.vapi.ip6nd_proxy_enable_disable(
            sw_if_index=self.pg1.sw_if_index, is_enable=0
        )
        redirect.remove_vpp_config()

    def _ns_packet(
        self,
        target: str,
        multicast: bool = False,
        source: str | None = None,
        with_slla: bool = True,
    ) -> Packet:
        """Build an NS selecting either mirror input path."""
        nsma = in6_getnsma(inet_pton(AF_INET6, target))
        packet = (
            Ether(
                src=self.pg1.remote_mac,
                dst=in6_getnsmac(nsma) if multicast else self.pg1.local_mac,
            )
            / IPv6(
                src=source or self.pg1.remote_ip6,
                dst=inet_ntop(AF_INET6, nsma) if multicast else self.pg1.local_ip6,
                hlim=255,
            )
            / ICMPv6ND_NS(tgt=target)
        )
        if with_slla:
            packet /= ICMPv6NDOptSrcLLAddr(lladdr=self.pg1.remote_mac)
        return packet

    def _assert_na_checksum(self, packet: Packet) -> None:
        """Verify a received NA checksum independently with Scapy."""
        checked = packet[IPv6].copy()
        checksum = checked[ICMPv6ND_NA].cksum
        del checked[ICMPv6ND_NA].cksum
        self.assertEqual(IPv6(bytes(checked))[ICMPv6ND_NA].cksum, checksum)

    def test_ns_validation(self) -> None:
        """Invalid solicitations cannot trigger replies or learning on either path."""
        self._enable_mirror()
        cases = [
            ("IPv6", "hlim", 64),
            ("ICMPv6ND_NS", "cksum", 0),
            ("ICMPv6ND_NS", "code", 1),
            ("IPv6", "src", "ff02::1234"),
            ("ICMPv6ND_NS", "tgt", "::"),
            ("ICMPv6ND_NS", "tgt", "ff02::1234"),
            ("ICMPv6NDOptSrcLLAddr", "len", 0),
            ("ICMPv6NDOptSrcLLAddr", "len", 2),
            ("IPv6", "plen", 16),
            ("IPv6", "plen", 24),
            ("IPv6", "plen", 64),
        ]
        for multicast in [False, True]:
            path_cases = (
                cases
                if not multicast
                else [
                    ("IPv6", "hlim", 64),
                    ("ICMPv6ND_NS", "cksum", 0),
                    ("ICMPv6NDOptSrcLLAddr", "len", 0),
                ]
            )
            for index, (layer, field, value) in enumerate(path_cases):
                with self.subTest(multicast=multicast, layer=layer, field=field):
                    source = self._na_target(index + 100 * multicast)
                    packet = self._ns_packet(self.pg0.remote_ip6, multicast, source)
                    setattr(packet.getlayer(layer), field, value)
                    self.send_and_assert_no_replies(self.pg1, packet)
                    self.assertFalse(find_nbr(self, self.pg1.sw_if_index, source))
            packet = self._ns_packet(self.pg0.remote_ip6, multicast)
            packet[IPv6].remove_payload()
            packet[IPv6].nh = 58
            packet /= Raw(b"\x87\x00\x00\x00\x00\x00\x00\x00")
            self.send_and_assert_no_replies(self.pg1, packet)
        for destination in ["ff02::1", "ff02::1:ff00:1234"]:
            packet = self._ns_packet(self.pg0.remote_ip6, multicast=True)
            packet[IPv6].dst = destination
            packet[Ether].dst = "33:33:00:00:00:01"
            self.send_and_assert_no_replies(self.pg1, packet)

    def test_nd_options(self) -> None:
        """NS/NA options may be absent, reordered or split across buffer boundaries."""
        self._enable_mirror()
        for multicast in [False, True]:
            for index, (before, size) in enumerate(
                [(True, 1), (False, 1), (True, 255)]
            ):
                with self.subTest(multicast=multicast, before=before, size=size):
                    source = self._na_target(index + 100 * multicast)
                    packet = self._ns_packet(self.pg0.remote_ip6, multicast, source)
                    slla = packet[ICMPv6NDOptSrcLLAddr].copy()
                    unknown = ICMPv6NDOptUnknown(
                        type=253, len=size, data=b"x" * (size * 8 - 2)
                    )
                    packet[ICMPv6ND_NS].remove_payload()
                    packet /= unknown / slla if before else slla / unknown
                    reply = self.send_and_expect(self.pg1, packet, self.pg1)[0]
                    self.assertEqual(reply[ICMPv6ND_NA].tgt, self.pg0.remote_ip6)
                    self.assertEqual(reply[ICMPv6ND_NA].O, 0)
                    self.assertEqual(reply[ICMPv6ND_NA].S, 1)
                    self.assertEqual(reply[IPv6].plen, 32)
                    self.assertEqual(reply[IPv6].hlim, 255)
                    self.assertEqual(
                        reply[ICMPv6NDOptDstLLAddr].lladdr, self.pg1.local_mac
                    )
                    self._assert_na_checksum(reply)
                    self.assertTrue(
                        find_nbr(
                            self, self.pg1.sw_if_index, source, mac=self.pg1.remote_mac
                        )
                    )
                    self.assertFalse(find_route(self, source, 128))
        for index, unknown in enumerate([False, True]):
            source = self._na_target(200 + index)
            packet = self._ns_packet(
                self.pg0.remote_ip6, source=source, with_slla=False
            )
            if unknown:
                packet /= ICMPv6NDOptUnknown(type=253, len=1, data=b"abcdef")
            reply = self.send_and_expect(self.pg1, packet, self.pg1)[0]
            self.assertEqual(reply[IPv6].plen, 32)
            self.assertEqual(reply[ICMPv6NDOptDstLLAddr].lladdr, self.pg1.local_mac)
            self.assertEqual(reply[ICMPv6ND_NA].O, 0)
            self._assert_na_checksum(reply)
            self.assertFalse(find_nbr(self, self.pg1.sw_if_index, source))
        for index, (before, size) in enumerate([(True, 1), (False, 1), (True, 255)]):
            with self.subTest(na=True, before=before, size=size):
                target = self._na_target(300 + index)
                packet = self._na_packet(target)
                tlla = packet[ICMPv6NDOptDstLLAddr].copy()
                unknown = ICMPv6NDOptUnknown(
                    type=253, len=size, data=b"x" * (size * 8 - 2)
                )
                packet[ICMPv6ND_NA].remove_payload()
                packet /= unknown / tlla if before else tlla / unknown
                self.send_and_assert_no_replies(self.pg1, packet)
                self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
                self.assertFalse(find_route(self, target, 128))

    def test_nd_ownership(self) -> None:
        """Protect owned targets and scoped link-local identities while sharing globals."""
        self._enable_mirror()
        for target in [self.pg1.local_ip6_ll, self.pg1.local_ip6, self.pg0.local_ip6]:
            with self.subTest(target=target):
                self.send_and_assert_no_replies(self.pg1, self._na_packet(target))
                self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))
        self.send_and_assert_no_replies(
            self.pg1, self._na_packet(self.pg0.local_ip6_ll)
        )
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, self.pg0.local_ip6_ll))
        for source in [self.pg1.local_ip6_ll, self.pg1.local_ip6]:
            packet = self._ns_packet(self.pg1.local_ip6, source=source)
            reply = self.send_and_expect(self.pg1, packet, self.pg1)[0]
            self.assertEqual(reply[ICMPv6ND_NA].O, 1)
            self.assertEqual(
                find_nbr(self, self.pg1.sw_if_index, source),
                source == self.pg1.local_ip6,
            )
        echo = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.pg0.remote_ip6, dst=self.pg1.local_ip6)
            / ICMPv6EchoRequest()
        )
        self.pg0.resolve_ndp()
        reply = self.send_and_expect(self.pg0, echo, self.pg0)[0]
        self.assertTrue(reply.haslayer(ICMPv6EchoReply))
        self.vapi.ip6nd_proxy_enable_disable(
            sw_if_index=self.pg1.sw_if_index, is_enable=0
        )
        for interface, target in [
            (self.pg1, self.pg1.local_ip6_ll),
            (self.pg0, self.pg0.local_ip6_ll),
            (self.pg0, self.pg0.local_ip6),
        ]:
            ns = (
                Ether(src=interface.remote_mac, dst=interface.local_mac)
                / IPv6(src=interface.remote_ip6_ll, dst=target, hlim=255)
                / ICMPv6ND_NS(tgt=target)
                / ICMPv6NDOptSrcLLAddr(lladdr=interface.remote_mac)
            )
            reply = self.send_and_expect(interface, ns, interface)[0]
            self.assertEqual(reply[ICMPv6ND_NA].tgt, target)

    def test_ns_dad(self) -> None:
        """DAD bypasses mirror learning and local replies clear S and use multicast MAC."""
        self._enable_mirror()
        dad = self._ns_packet(
            self.pg1.local_ip6, multicast=True, source="::", with_slla=False
        )
        reply = self.send_and_expect(self.pg1, dad, self.pg1)[0]
        self.assertEqual(reply[IPv6].dst, "ff02::1")
        self.assertEqual(reply[Ether].dst, "33:33:00:00:00:01")
        self.assertEqual(reply[ICMPv6ND_NA].S, 0)
        self._assert_na_checksum(reply)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, "::"))
        unknown = self._ns_packet(
            self._na_target(), multicast=True, source="::", with_slla=False
        )
        self.send_and_assert_no_replies(self.pg1, unknown)
        invalid = [
            self._ns_packet(self.pg1.local_ip6, source="::", with_slla=False),
            self._ns_packet(self.pg1.local_ip6, multicast=True, source="::"),
        ]
        for packet in invalid:
            self.send_and_assert_no_replies(self.pg1, packet)

    def test_na_validation(self) -> None:
        """Unicast/multicast validation protects new and already resolved mappings."""
        self._enable_mirror()
        existing = self._na_target(100)
        self.send_and_assert_no_replies(self.pg1, self._na_packet(existing))
        cases = [
            {"IPv6.hlim": 64},
            {"ICMPv6ND_NA.cksum": 0},
            {"ICMPv6ND_NA.code": 1},
            {"IPv6.src": "::"},
            {"IPv6.src": "ff02::1234"},
            {"ICMPv6ND_NA.tgt": "::"},
            {"ICMPv6ND_NA.tgt": "ff02::1234"},
            {"ICMPv6NDOptDstLLAddr.len": 0},
            {"ICMPv6NDOptDstLLAddr.len": 2},
            {"IPv6.plen": 16},
            {"IPv6.plen": 24},
            {"IPv6.plen": 64},
        ]
        for index, fields in enumerate(cases):
            with self.subTest(fields=fields):
                packet = self._na_packet(self._na_target(index), **fields)
                target = packet[ICMPv6ND_NA].tgt
                self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))
                self.send_and_assert_no_replies(self.pg1, packet)
                self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target))
        packet = self._na_packet(existing, **{"ICMPv6ND_NA.cksum": 0})
        packet[ICMPv6NDOptDstLLAddr].lladdr = "02:de:ad:be:ef:02"
        self.send_and_assert_no_replies(self.pg1, packet)
        self.assertTrue(
            find_nbr(self, self.pg1.sw_if_index, existing, mac="02:de:ad:be:ef:01")
        )
        short = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(
                src=self.pg1.remote_ip6_ll, dst=self.pg1.local_ip6_ll, hlim=255, nh=58
            )
            / Raw(b"\x88\x00\x00\x00\x00\x00\x00\x00")
        )
        self.send_and_assert_no_replies(self.pg1, short)
        for index, fields in enumerate(
            [
                {},
                {"IPv6.hlim": 64},
                {"ICMPv6ND_NA.cksum": 0},
                {"ICMPv6ND_NA.S": 1},
                {"IPv6.src": "::"},
            ]
        ):
            with self.subTest(multicast=True, fields=fields):
                target = self._na_target(200 + index)
                packet = self._na_packet(target, destination="ff02::1")
                packet[Ether].dst = "33:33:00:00:00:01"
                packet[IPv6].src = self.pg1.remote_ip6
                packet[ICMPv6ND_NA].S = 0
                for field, value in fields.items():
                    layer, name = field.split(".")
                    setattr(packet.getlayer(layer), name, value)
                self.send_and_assert_no_replies(self.pg1, packet)
                self.assertEqual(
                    find_nbr(self, self.pg1.sw_if_index, target), not fields
                )
        owned = self._na_packet(self.pg1.local_ip6, destination="ff02::1")
        owned[Ether].dst = "33:33:00:00:00:01"
        owned[IPv6].src = self.pg1.remote_ip6
        owned[ICMPv6ND_NA].S = 0
        self.send_and_assert_no_replies(self.pg1, owned)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, self.pg1.local_ip6))

    def test_unicast_na_override(self) -> None:
        """O=0 preserves a resolved MAC through mirror and ordinary ND processing."""
        self._enable_mirror()
        target = self._na_target()
        self.send_and_assert_no_replies(self.pg1, self._na_packet(target))
        update = self._na_packet(target)
        update[ICMPv6ND_NA].O = 0
        update[ICMPv6NDOptDstLLAddr].lladdr = "02:de:ad:be:ef:02"
        self.send_and_assert_no_replies(self.pg1, update)
        self.assertTrue(
            find_nbr(self, self.pg1.sw_if_index, target, mac="02:de:ad:be:ef:01")
        )
        update[ICMPv6ND_NA].O = 1
        self.send_and_assert_no_replies(self.pg1, update)
        self.assertTrue(
            find_nbr(self, self.pg1.sw_if_index, target, mac="02:de:ad:be:ef:02")
        )

    def test_neighbor_forwarding(self) -> None:
        """Learning preserves routed next hops and enables genuine attached peers."""
        self.pg0.resolve_ndp()
        self._enable_mirror()
        target = self._na_target()
        route = VppIpRoute(
            self, target, 128, [VppRoutePath(self.pg0.remote_ip6, self.pg0.sw_if_index)]
        ).add_vpp_config()
        self.send_and_assert_no_replies(self.pg1, self._na_packet(target))
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        packet = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(src=self.pg1.remote_ip6, dst=target)
            / ICMPv6EchoRequest()
        )
        reply = self.send_and_expect(self.pg1, packet, self.pg0)[0]
        self.assertEqual(reply[Ether].dst, self.pg0.remote_mac)
        route.remove_vpp_config()
        target = self.pg1.remote_ip6
        self.send_and_assert_no_replies(self.pg1, self._na_packet(target))
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.assertTrue(find_route(self, target, 128))
        packet = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.pg0.remote_ip6, dst=target)
            / ICMPv6EchoRequest()
        )
        forwarded = self.send_and_expect(self.pg0, packet, self.pg1)[0]
        self.assertEqual(forwarded[Ether].dst, "02:de:ad:be:ef:01")

    def test_neighbor_lifecycle(self) -> None:
        """Attachment and table changes preserve the cache-only forwarding policy."""
        self.pg1.unconfig_ip6()
        self.pg1.ip6_enable()
        self.pg1.config_ip6()
        self.addCleanup(self.pg1.ip6_disable)
        self._enable_mirror()
        target = self._na_target()
        packet = self._na_packet(target)
        self.send_and_assert_no_replies(self.pg1, packet)
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.assertFalse(find_route(self, target, 128))
        route = VppIpRoute(
            self, target, 64, [VppRoutePath("::", self.pg1.sw_if_index)]
        ).add_vpp_config()
        self.send_and_assert_no_replies(self.pg1, packet)
        self.assertTrue(find_route(self, target, 128))
        self.send_and_assert_no_replies(self.pg1, packet)
        self.assertTrue(find_route(self, target, 128))
        route.remove_vpp_config()
        self.send_and_assert_no_replies(self.pg1, packet)
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
        self.assertFalse(find_route(self, target, 128))
        VppIpTable(self, 77, is_ip6=1).add_vpp_config()
        self.pg1.unconfig_ip6()
        try:
            self.pg1.set_table_ip6(77)
            self.assertTrue(find_nbr(self, self.pg1.sw_if_index, target))
            self.assertFalse(find_route(self, target, 128, table_id=77))
        finally:
            self.pg1.set_table_ip6(0)
            self.pg1.config_ip6()

    def test_na_relay(self) -> None:
        """NA learning and option rewrites preserve Ethernet relay without reflection."""
        self._enable_mirror()
        self.pg1.resolve_ndp()
        packet = self._na_packet(self._na_target(), destination=self.pg1.remote_ip6)
        self.send_and_assert_no_replies(self.pg1, packet)
        VppNeighbor(
            self, self.pg1.sw_if_index, self.pg1.remote_mac, self.pg1.remote_ip6_ll
        ).add_vpp_config()
        self.assertTrue(find_nbr(self, self.pg1.sw_if_index, self.pg1.remote_ip6_ll))
        packet = self._na_packet(self._na_target(1), destination=self.pg1.remote_ip6_ll)
        self.send_and_assert_no_replies(self.pg1, packet)
        self._set_unnumbered()
        self.pg0.resolve_ndp()
        target = self.pg0.remote_ip6
        learned_mac = "02:de:ad:be:ef:01"
        packet = self._na_packet(target, destination=target)
        packet[ICMPv6ND_NA].remove_payload()
        packet /= ICMPv6NDOptSrcLLAddr(lladdr=learned_mac)
        reply = self.send_and_expect(self.pg1, packet, self.pg0)[0]
        self.assertEqual(reply[IPv6].dst, target)
        self.assertTrue(reply.haslayer(ICMPv6ND_NA))
        self.assertEqual(reply[IPv6].hlim, 255)
        self.pg1.assert_nothing_captured(timeout=0.1)
        self.assertFalse(find_nbr(self, self.pg1.sw_if_index, target, mac=learned_mac))
        for before, size in [
            (True, 0),
            (True, 1),
            (False, 1),
            (True, 246),
            (True, 255),
        ]:
            with self.subTest(before=before, size=size):
                packet = self._na_packet(target, destination=target)
                unknown_size = size * 8
                if size:
                    tlla = packet[ICMPv6NDOptDstLLAddr].copy()
                    unknown = ICMPv6NDOptUnknown(
                        type=253, len=size, data=b"x" * (unknown_size - 2)
                    )
                    packet[ICMPv6ND_NA].remove_payload()
                    packet /= unknown / tlla if before else tlla / unknown
                reply = self.send_and_expect(self.pg1, packet, self.pg0)[0]
                self.assertEqual(reply[IPv6].dst, target)
                self.assertTrue(reply.haslayer(ICMPv6ND_NA))
                self.assertEqual(reply[IPv6].hlim, 255)
                # Scapy 2.4.5 leaves unknown ND options and their successors as raw bytes.
                options = bytes(reply[ICMPv6ND_NA].payload)
                expected_tlla = bytes(ICMPv6NDOptDstLLAddr(lladdr=self.pg0.local_mac))
                tlla_offset = unknown_size if before else 0
                self.assertEqual(
                    options[tlla_offset : tlla_offset + len(expected_tlla)],
                    expected_tlla,
                )
                self._assert_na_checksum(reply)
                self.pg1.assert_nothing_captured(timeout=0.1)
                self.assertTrue(
                    find_nbr(self, self.pg1.sw_if_index, target, mac=learned_mac)
                )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
