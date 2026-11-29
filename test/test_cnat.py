#!/usr/bin/env python3

import struct
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_ip import INVALID_INDEX
from itertools import product
from config import config
from vpp_papi import VppEnum
from vpp_vxlan_tunnel import VppVxlanTunnel
from vpp_ip_route import (
    VppIpRoute,
    VppRoutePath,
    VppIpTable,
    FibPathProto,
    VppMplsLabel,
    VppMplsRoute,
    VppMplsTable,
)

from scapy.packet import Raw
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP, TCP, ICMP
from scapy.layers.inet import IPerror, TCPerror, UDPerror, ICMPerror
from scapy.layers.inet6 import IPv6, IPerror6, ICMPv6DestUnreach
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6EchoReply
from scapy.layers.inet6 import ICMPv6TimeExceeded, ICMPv6PacketTooBig

from ipaddress import ip_network

from vpp_object import VppObject
from vpp_papi import VppEnum
from vpp_neighbor import VppNeighbor
from vpp_lo_interface import VppLoInterface
from vpp_papi_provider import CliFailedCommandError, UnexpectedApiReturnValueError

N_PKTS = 15
N_REMOTE_HOSTS = 3
N_SESSIONS_MAX = 256
N_SESSIONS_PER_VRF = 200
CNAT_TR_FLAG_NO_CLIENT = 8

SRC = 0
DST = 1


class CnatCommonTestCase(VppTestCase):
    """CNat common test class"""

    #
    # turn the scanner off whilst testing otherwise sessions
    # will time out
    #
    extra_vpp_config = [
        "cnat",
        "{",
        "session-cleanup-timeout",
        "0.1",
        "session-max-age",
        "10",
        "tcp-max-age",
        "10",
        "scanner",
        "off",
        "session-max",
        f"{N_SESSIONS_MAX}",
        "session-max-per-vrf",
        f"{N_SESSIONS_PER_VRF}",
        "session-log2-pool-size",
        "0",
        "}",
    ]

    @classmethod
    def setUpClass(cls):
        super(CnatCommonTestCase, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(CnatCommonTestCase, cls).tearDownClass()


class Endpoint(object):
    """CNat endpoint"""

    def __init__(self, pg=None, pgi=None, port=0, is_v6=False, ip=None):
        self.port = port
        self.is_v6 = is_v6
        self.sw_if_index = INVALID_INDEX
        if pg is not None and pgi is not None:
            # pg interface specified and remote index
            self.ip = self.get_ip46(pg.remote_hosts[pgi])
        elif pg is not None:
            self.ip = None
            self.sw_if_index = pg.sw_if_index
        elif ip is not None:
            self.ip = ip
        else:
            self.ip = "::" if self.is_v6 else "0.0.0.0"

    def get_ip46(self, obj):
        if self.is_v6:
            return obj.ip6
        return obj.ip4

    def udpate(self, **kwargs):
        self.__init__(**kwargs)

    def _vpp_if_af(self):
        if self.is_v6:
            return VppEnum.vl_api_address_family_t.ADDRESS_IP6
        return VppEnum.vl_api_address_family_t.ADDRESS_IP4

    def encode(self):
        return {
            "addr": self.ip,
            "port": self.port,
            "sw_if_index": self.sw_if_index,
            "if_af": self._vpp_if_af(),
        }

    def __str__(self):
        return "%s:%d" % (self.ip, self.port)


class Translation(VppObject):
    def __init__(self, test, iproto, vip, paths, fhc):
        self._test = test
        self.vip = vip
        self.iproto = iproto
        self.paths = paths
        self.fhc = fhc
        self.id = None

    def __str__(self):
        return "%s %s %s" % (self.vip, self.iproto, self.paths)

    def _vl4_proto(self):
        ip_proto = VppEnum.vl_api_ip_proto_t
        return {
            UDP: ip_proto.IP_API_PROTO_UDP,
            TCP: ip_proto.IP_API_PROTO_TCP,
        }[self.iproto]

    def _encoded_paths(self):
        return [
            {"src_ep": src.encode(), "dst_ep": dst.encode()}
            for (src, dst) in self.paths
        ]

    def add_vpp_config(self, flags=0):
        r = self._test.vapi.cnat_translation_update(
            {
                "vip": self.vip.encode(),
                "ip_proto": self._vl4_proto(),
                "n_paths": len(self.paths),
                "paths": self._encoded_paths(),
                "flow_hash_config": self.fhc,
                "flags": flags,
            }
        )
        self._test.registry.register(self, self._test.logger)
        self.id = r.id
        return self

    def remove_vpp_config(self):
        assert self.id is not None
        self._test.vapi.cnat_translation_del(id=self.id)
        return self

    def query_vpp_config(self):
        for t in self._test.vapi.cnat_translation_dump():
            if self.id == t.translation.id:
                return t.translation
        return None


class CnatTestContext(object):
    """
    Usage :

    ctx = CnatTestContext(self, TCP, is_v6=True)

    # send pg0.remote[0]:1234 -> pg1.remote[0]:6661
    ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 0, 6661)

    # We expect this to be NATed as
    # pg2.remote[0]:<anyport> -> pg1.remote[0]:6661
    ctx.cnat_expect(self.pg2, 0, None, self.pg1, 0, 6661)

    # After running cnat_expect, we can send back the received packet
    # and expect it be 'unnated' so that we get the original packet
    ctx.cnat_send_return().cnat_expect_return()

    # same thing for ICMP errors
    ctx.cnat_send_icmp_return_error().cnat_expect_icmp_error_return()
    """

    def __init__(self, test, L4PROTO, is_v6):
        self.L4PROTO = L4PROTO
        self.is_v6 = is_v6
        self._test = test

    def get_ip46(self, obj):
        if self.is_v6:
            return obj.ip6
        return obj.ip4

    @property
    def IP46(self):
        return IPv6 if self.is_v6 else IP

    def cnat_send(
        self, src_pg, src_id, src_port, dst_pg, dst_id, dst_port, no_replies=False
    ):
        if isinstance(src_id, int):
            self.src_addr = self.get_ip46(src_pg.remote_hosts[src_id])
        else:
            self.src_addr = src_id
        if isinstance(dst_id, int):
            self.dst_addr = self.get_ip46(dst_pg.remote_hosts[dst_id])
        else:
            self.dst_addr = dst_id
        self.src_port = src_port  # also ICMP id
        self.dst_port = dst_port  # also ICMP type

        if self.L4PROTO in [TCP, UDP]:
            l4 = self.L4PROTO(sport=self.src_port, dport=self.dst_port)
        elif self.L4PROTO in [ICMP] and not self.is_v6:
            l4 = self.L4PROTO(id=self.src_port, type=self.dst_port)
        elif self.L4PROTO in [ICMP] and self.is_v6:
            l4 = ICMPv6EchoRequest(id=self.src_port)
        p1 = (
            Ether(src=src_pg.remote_mac, dst=src_pg.local_mac)
            / self.IP46(src=self.src_addr, dst=self.dst_addr)
            / l4
            / Raw()
        )

        if no_replies:
            self._test.send_and_assert_no_replies(src_pg, p1 * N_PKTS, dst_pg)
        else:
            self.rxs = self._test.send_and_expect(src_pg, p1 * N_PKTS, dst_pg)
        self.expected_src_pg = src_pg
        self.expected_dst_pg = dst_pg
        return self

    def cnat_expect(
        self, src_pg, src_id, src_port, dst_pg, dst_id, dst_port, only_udp=False
    ):
        if isinstance(src_id, int):
            self.expect_src_addr = self.get_ip46(src_pg.remote_hosts[src_id])
        else:
            self.expect_src_addr = src_id
        if isinstance(dst_id, int):
            self.expect_dst_addr = self.get_ip46(dst_pg.remote_hosts[dst_id])
        else:
            self.expect_dst_addr = dst_id
        self.expect_src_port = src_port
        self.expect_dst_port = dst_port

        if self.expect_src_port is None:
            if self.L4PROTO in [TCP, UDP]:
                self.expect_src_port = self.rxs[0][self.L4PROTO].sport
            elif self.L4PROTO in [ICMP] and not self.is_v6:
                self.expect_src_port = self.rxs[0][self.L4PROTO].id
            elif self.L4PROTO in [ICMP] and self.is_v6:
                self.expect_src_port = self.rxs[0][ICMPv6EchoRequest].id

        for rx in self.rxs:
            self._test.assert_packet_checksums_valid(rx)
            self._test.assertEqual(rx[self.IP46].dst, self.expect_dst_addr)
            self._test.assertEqual(rx[self.IP46].src, self.expect_src_addr)
            if self.L4PROTO in [TCP, UDP]:
                if not (only_udp) or self.L4PROTO == UDP:
                    self._test.assertEqual(rx[self.L4PROTO].dport, self.expect_dst_port)
                    self._test.assertEqual(rx[self.L4PROTO].sport, self.expect_src_port)
            elif self.L4PROTO in [ICMP] and not self.is_v6:
                self._test.assertEqual(rx[self.L4PROTO].type, self.expect_dst_port)
                self._test.assertEqual(rx[self.L4PROTO].id, self.expect_src_port)
            elif self.L4PROTO in [ICMP] and self.is_v6:
                self._test.assertEqual(rx[ICMPv6EchoRequest].id, self.expect_src_port)
        return self

    def cnat_send_return(self):
        """This sends the return traffic"""
        if self.L4PROTO in [TCP, UDP]:
            l4 = self.L4PROTO(sport=self.expect_dst_port, dport=self.expect_src_port)
        elif self.L4PROTO in [ICMP] and not self.is_v6:
            # icmp type 0 if echo reply
            l4 = self.L4PROTO(id=self.expect_src_port, type=0)
        elif self.L4PROTO in [ICMP] and self.is_v6:
            l4 = ICMPv6EchoReply(id=self.expect_src_port)
        src_mac = self.expected_dst_pg.remote_mac
        p1 = (
            Ether(src=src_mac, dst=self.expected_dst_pg.local_mac)
            / self.IP46(src=self.expect_dst_addr, dst=self.expect_src_addr)
            / l4
            / Raw()
        )

        self.return_rxs = self._test.send_and_expect(
            self.expected_dst_pg, p1 * N_PKTS, self.expected_src_pg
        )
        return self

    def cnat_expect_return(self):
        for rx in self.return_rxs:
            self._test.assert_packet_checksums_valid(rx)
            self._test.assertEqual(rx[self.IP46].dst, self.src_addr)
            self._test.assertEqual(rx[self.IP46].src, self.dst_addr)
            if self.L4PROTO in [TCP, UDP]:
                self._test.assertEqual(rx[self.L4PROTO].dport, self.src_port)
                self._test.assertEqual(rx[self.L4PROTO].sport, self.dst_port)
            elif self.L4PROTO in [ICMP] and not self.is_v6:
                # icmp type 0 if echo reply
                self._test.assertEqual(rx[self.L4PROTO].type, 0)
                self._test.assertEqual(rx[self.L4PROTO].id, self.src_port)
            elif self.L4PROTO in [ICMP] and self.is_v6:
                self._test.assertEqual(rx[ICMPv6EchoReply].id, self.src_port)
        return self

    def cnat_send_icmp_return_error(self):
        """
        This called after cnat_expect will send an icmp error
        on the reverse path
        """
        ICMPelem = ICMPv6DestUnreach(code=1) if self.is_v6 else ICMP(type=11)
        InnerIP = self.rxs[0][self.IP46]
        p1 = (
            Ether(
                src=self.expected_dst_pg.remote_mac, dst=self.expected_dst_pg.local_mac
            )
            / self.IP46(src=self.expect_dst_addr, dst=self.expect_src_addr)
            / ICMPelem
            / InnerIP
        )
        self.return_rxs = self._test.send_and_expect(
            self.expected_dst_pg, p1 * N_PKTS, self.expected_src_pg
        )
        return self

    def cnat_expect_icmp_error_return(self):
        ICMP46 = ICMPv6DestUnreach if self.is_v6 else ICMP
        IP46err = IPerror6 if self.is_v6 else IPerror
        L4err = TCPerror if self.L4PROTO is TCP else UDPerror
        for rx in self.return_rxs:
            self._test.assert_packet_checksums_valid(rx)
            self._test.assertEqual(rx[self.IP46].dst, self.src_addr)
            self._test.assertEqual(rx[self.IP46].src, self.dst_addr)
            self._test.assertEqual(rx[ICMP46][IP46err].src, self.src_addr)
            self._test.assertEqual(rx[ICMP46][IP46err].dst, self.dst_addr)
            self._test.assertEqual(rx[ICMP46][IP46err][L4err].sport, self.src_port)
            self._test.assertEqual(rx[ICMP46][IP46err][L4err].dport, self.dst_port)
        return self


# -------------------------------------------------------------------
# -------------------------------------------------------------------
# -------------------------------------------------------------------
# -------------------------------------------------------------------


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatTranslation(CnatCommonTestCase):
    """CNat Translation"""

    @classmethod
    def setUpClass(cls):
        super(TestCNatTranslation, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestCNatTranslation, cls).tearDownClass()

    def setUp(self):
        super(TestCNatTranslation, self).setUp()

        self.create_pg_interfaces(range(3))
        self.pg0.generate_remote_hosts(N_REMOTE_HOSTS)
        self.pg1.generate_remote_hosts(N_REMOTE_HOSTS)

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()
            i.configure_ipv4_neighbors()
            i.configure_ipv6_neighbors()

    def tearDown(self):
        for translation in self.translations:
            translation.remove_vpp_config()
        for translation in self.mbtranslations:
            translation.remove_vpp_config()

        self.vapi.cnat_session_purge()
        self.assertFalse(self.vapi.cnat_session_dump())

        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super(TestCNatTranslation, self).tearDown()

    def cnat_fhc_translation(self):
        """CNat Translation"""
        self.logger.info(self.vapi.cli("sh cnat client"))
        self.logger.info(self.vapi.cli("sh cnat translation"))

        for nbr, translation in enumerate(self.mbtranslations):
            vip = translation.vip

            #
            # Flows to the VIP with same ips and different source ports are loadbalanced identically
            # in both cases of flow hash 0x03 (src ip and dst ip) and 0x08 (dst port)
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg1, vip.ip, vip.port)
                dport1 = ctx.rxs[0][ctx.L4PROTO].dport
                ctx._test.assertIn(
                    dport1,
                    [translation.paths[0][DST].port, translation.paths[1][DST].port],
                )
                ctx.cnat_expect(self.pg0, src_pgi, sport, self.pg1, nbr, dport1)

                ctx.cnat_send(
                    self.pg0, src_pgi, sport + 122, self.pg1, vip.ip, vip.port
                )
                dport2 = ctx.rxs[0][ctx.L4PROTO].dport
                ctx._test.assertIn(
                    dport2,
                    [translation.paths[0][DST].port, translation.paths[1][DST].port],
                )
                ctx.cnat_expect(self.pg0, src_pgi, sport + 122, self.pg1, nbr, dport2)

                ctx._test.assertEqual(dport1, dport2)

    def cnat_enable_features(self, enable=1):
        for idx in [self.pg0.sw_if_index, self.pg1.sw_if_index, self.pg2.sw_if_index]:
            self.vapi.feature_cnat_enable_disable(
                sw_if_index=idx,
                enable_disable=enable,
            )

    def get_ip46(self, obj):
        return obj.ip4

    def make_encap_vxlan(self):
        rv = VppVxlanTunnel(
            self,
            src=self.get_ip46(self.pg1.remote_hosts[0]),
            dst=self.get_ip46(self.pg2.remote_hosts[0]),
            vni=3344,
            is_l3=True,
        )
        rrv = VppVxlanTunnel(
            self,
            src=self.get_ip46(self.pg2.remote_hosts[0]),
            dst=self.get_ip46(self.pg1.remote_hosts[0]),
            vni=3344,
            is_l3=True,
        )
        rv.add_vpp_config()
        rrv.add_vpp_config()
        self.vapi.sw_interface_set_unnumbered(
            sw_if_index=self.pg1.sw_if_index, unnumbered_sw_if_index=rv.sw_if_index
        )
        self.vapi.sw_interface_set_flags(
            rv.sw_if_index,
            flags=VppEnum.vl_api_if_status_flags_t.IF_STATUS_API_FLAG_ADMIN_UP,
        )
        self.vapi.sw_interface_set_unnumbered(
            sw_if_index=self.pg2.sw_if_index, unnumbered_sw_if_index=rrv.sw_if_index
        )
        self.vapi.sw_interface_set_flags(
            rrv.sw_if_index,
            flags=VppEnum.vl_api_if_status_flags_t.IF_STATUS_API_FLAG_ADMIN_UP,
        )
        VppNeighbor(
            self, rv.sw_if_index, "00:11:22:33:44:55", "2.2.2.2", is_static=True
        ).add_vpp_config()
        VppNeighbor(
            self, rrv.sw_if_index, "00:11:22:33:44:66", "3.3.3.3", is_static=True
        ).add_vpp_config()
        ip4_via_tunnel = VppIpRoute(
            self,
            "2.2.2.2",
            24,
            [
                VppRoutePath(
                    "2.2.2.2",
                    rv.sw_if_index,
                    proto=FibPathProto.FIB_PATH_NH_PROTO_IP4,
                )
            ],
        )
        ip4_via_tunnel.add_vpp_config()
        rip4_via_tunnel = VppIpRoute(
            self,
            "3.3.3.3",
            24,
            [
                VppRoutePath(
                    "3.3.3.3",
                    rrv.sw_if_index,
                    proto=FibPathProto.FIB_PATH_NH_PROTO_IP4,
                )
            ],
        )
        rip4_via_tunnel.add_vpp_config()
        self.logger.info(self.vapi.cli("sh vxlan tunnel"))
        self.logger.info(self.vapi.cli("sh int addr"))
        self.logger.info(self.vapi.cli("sh ip fib"))

    def make_encap(self):
        rv = self.vapi.ipip_add_tunnel(
            tunnel={
                "src": self.get_ip46(self.pg1.remote_hosts[0]),
                "dst": self.get_ip46(self.pg2.remote_hosts[0]),
                "table_id": 0,
                "instance": 0xFFFFFFFF,
                "dscp": 0x0,
                "flags": 0,
            }
        )
        rrv = self.vapi.ipip_add_tunnel(
            tunnel={
                "src": self.get_ip46(self.pg2.remote_hosts[0]),
                "dst": self.get_ip46(self.pg1.remote_hosts[0]),
                "table_id": 0,
                "instance": 0xFFFFFFFF,
                "dscp": 0x0,
                "flags": 0,
            }
        )

        self.vapi.sw_interface_set_unnumbered(
            sw_if_index=self.pg1.sw_if_index, unnumbered_sw_if_index=rv.sw_if_index
        )
        self.vapi.sw_interface_set_flags(
            rv.sw_if_index,
            flags=VppEnum.vl_api_if_status_flags_t.IF_STATUS_API_FLAG_ADMIN_UP,
        )
        self.vapi.sw_interface_set_unnumbered(
            sw_if_index=self.pg2.sw_if_index, unnumbered_sw_if_index=rrv.sw_if_index
        )
        self.vapi.sw_interface_set_flags(
            rrv.sw_if_index,
            flags=VppEnum.vl_api_if_status_flags_t.IF_STATUS_API_FLAG_ADMIN_UP,
        )
        ip4_via_tunnel = VppIpRoute(
            self,
            "2.2.2.2",
            24,
            [
                VppRoutePath(
                    "0.0.0.0",
                    rv.sw_if_index,
                    proto=FibPathProto.FIB_PATH_NH_PROTO_IP4,
                )
            ],
        )
        ip4_via_tunnel.add_vpp_config()
        rip4_via_tunnel = VppIpRoute(
            self,
            "3.3.3.3",
            24,
            [
                VppRoutePath(
                    "0.0.0.0",
                    rrv.sw_if_index,
                    proto=FibPathProto.FIB_PATH_NH_PROTO_IP4,
                )
            ],
        )
        rip4_via_tunnel.add_vpp_config()
        self.logger.info(self.vapi.cli("sh ipip tunnel"))
        self.logger.info(self.vapi.cli("sh int addr"))
        self.logger.info(self.vapi.cli("sh ip fib"))
        return rv, rrv, ip4_via_tunnel, rip4_via_tunnel

    def cnat_encap_vxlan(self):
        """CNat WIP translation"""
        for nbr, translation in enumerate(self.translations):
            vip = translation.vip

            #
            # Test Flows to the VIP
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            # ctx.cnat_send(self.pg0, 0, 1234, self.pg1, "2.2.2.2", 3434)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg2, vip.ip, vip.port)
                dst_port = translation.paths[0][DST].port
                ctx.cnat_expect(
                    self.pg1, 0, sport, self.pg2, nbr, dst_port, only_udp=True
                )
                # from vip to client
                ctx.cnat_send(self.pg2, "2.2.2.2", dst_port, self.pg0, src_pgi, sport)
                ctx.cnat_expect(self.pg2, vip.ip, vip.port, self.pg0, src_pgi, sport)

    def cnat_encap(self):
        """CNat WIP translation"""
        for nbr, translation in enumerate(self.translations):
            vip = translation.vip

            #
            # Test Flows to the VIP
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            # ctx.cnat_send(self.pg0, 0, 1234, self.pg1, "2.2.2.2", 3434)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg2, vip.ip, vip.port)
                dst_port = translation.paths[0][DST].port
                ctx.cnat_expect(self.pg1, 0, sport, self.pg2, nbr, dst_port)
                # from vip to client
                ctx.cnat_send(self.pg2, "2.2.2.2", dst_port, self.pg0, src_pgi, sport)
                ctx.cnat_expect(self.pg2, vip.ip, vip.port, self.pg0, src_pgi, sport)

        self.logger.info(self.vapi.cli("sh cnat session verbose 1"))
        self.logger.info(self.vapi.cli("sh cnat timestamp verbose 1"))
        # test no nat encap
        for nbr, translation in enumerate(self.translations):
            vip = translation.vip

            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for sport in [1233, 1234]:
                # no nat packets are encapsulated
                ctx.cnat_send(self.pg0, "3.3.3.3", sport, self.pg2, "2.2.2.2", 4455)
                ctx.cnat_expect(self.pg1, 0, sport, self.pg2, nbr, 4455)

                ctx.cnat_send(self.pg2, "2.2.2.2", sport, self.pg1, "3.3.3.3", 4455)
                ctx.cnat_expect(self.pg2, nbr, sport, self.pg1, nbr, 4455)
                # from vip to client

    def cnat_delete(self):
        """CNat Delete translation"""
        for nbr, translation in enumerate(self.translations):
            vip = translation.vip

            #
            # Test Flows to the VIP
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg1, vip.ip, vip.port)
                dst_port = translation.paths[0][DST].port
                ctx.cnat_expect(self.pg0, src_pgi, sport, self.pg1, nbr, dst_port)
                # from vip to client
                ctx.cnat_send_return().cnat_expect_return()
        self.logger.info(self.vapi.cli("sh cnat client"))
        self.logger.info(self.vapi.cli("sh cnat translation"))
        self.logger.info(self.vapi.cli("sh cnat session verbose 1"))
        self.logger.info(self.vapi.cli("sh cnat timestamp verbose 1"))
        sessions = self.vapi.cnat_session_dump()
        assert len(sessions) == N_REMOTE_HOSTS * 2 * len(self.translations) * 2

        for nbr, translation in enumerate(self.translations):
            #
            # Delete translation
            #
            translation.remove_vpp_config()
            # deleting translation results in deleting corresponding sessions
            self.vapi.cli("test cnat scanner on")
            sessions = self.vapi.cnat_session_dump()
            # a virtual sleep here would cause the sessions to expire, we should
            # be good without any.
            assert len(sessions) == N_REMOTE_HOSTS * 2 * 2 * (
                len(self.translations) - (nbr + 1)
            )
        self.vapi.cli("test cnat scanner off")

    def cnat_update(self):
        """CNat Update translation"""
        number_of_sessions = 0
        sessions_per_backend = {}
        for nbr, translation in enumerate(self.mbtranslations):
            vip = translation.vip
            sessions_per_backend[translation.paths[0][DST].port] = 0
            sessions_per_backend[translation.paths[1][DST].port] = 0
            #
            # Test Flows to the VIP
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg1, vip.ip, vip.port)
                dport1 = ctx.rxs[0][ctx.L4PROTO].dport
                ctx._test.assertIn(
                    dport1,
                    [translation.paths[0][DST].port, translation.paths[1][DST].port],
                )
                ctx.cnat_expect(self.pg0, src_pgi, sport, self.pg1, nbr, dport1)
                # from vip to client
                ctx.cnat_send_return().cnat_expect_return()
                sessions_per_backend[dport1] += 2
                sessions = self.vapi.cnat_session_dump()
            number_of_sessions += N_REMOTE_HOSTS * 2 * 2
            assert len(sessions) == number_of_sessions
            old_port_1 = translation.paths[1][DST].port
            translation.paths[1][DST].udpate(
                pg=self.pg2, pgi=0, port=5000, is_v6=vip.is_v6
            )
            translation.add_vpp_config()
            self.vapi.cli("test cnat scanner on")
            sessions = self.vapi.cnat_session_dump()
            number_of_sessions -= sessions_per_backend[old_port_1]
            assert len(sessions) == number_of_sessions
        self.vapi.cli("test cnat scanner off")

    def cnat_translation(self):
        """CNat Translation"""
        self.logger.info(self.vapi.cli("sh cnat client"))
        self.logger.info(self.vapi.cli("sh cnat translation"))

        for nbr, translation in enumerate(self.translations):
            vip = translation.vip

            #
            # Test Flows to the VIP
            #
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for src_pgi, sport in product(range(N_REMOTE_HOSTS), [1234, 1233]):
                # from client to vip
                ctx.cnat_send(self.pg0, src_pgi, sport, self.pg1, vip.ip, vip.port)
                dst_port = translation.paths[0][DST].port
                ctx.cnat_expect(self.pg0, src_pgi, sport, self.pg1, nbr, dst_port)
                # from vip to client
                ctx.cnat_send_return().cnat_expect_return()

                #
                # packets to the VIP that do not match a
                # translation are dropped
                #
                ctx.cnat_send(
                    self.pg0, src_pgi, sport, self.pg1, vip.ip, 6666, no_replies=True
                )

                #
                # packets from the VIP that do not match a
                # session are forwarded
                #
                ctx.cnat_send(self.pg1, nbr, 6666, self.pg0, src_pgi, sport)
                ctx.cnat_expect(self.pg1, nbr, 6666, self.pg0, src_pgi, sport)

            #
            # modify the translation to use a different backend
            #
            translation.paths[0][DST].udpate(
                pg=self.pg2, pgi=0, port=5000, is_v6=vip.is_v6
            )
            translation.add_vpp_config()

            #
            # new flows go to the new backend
            #
            for src_pgi in range(N_REMOTE_HOSTS):
                ctx.cnat_send(self.pg0, src_pgi, 9999, self.pg2, vip.ip, vip.port)
                ctx.cnat_expect(self.pg0, src_pgi, 9999, self.pg2, 0, 5000)

            self.logger.info(self.vapi.cli("sh cnat session verbose 1"))

        #
        # turn the scanner back on and wait until the sessions
        # all disapper
        #
        self.vapi.cli("test cnat scanner on")
        self.virtual_sleep(20)
        sessions = self.vapi.cnat_session_dump()
        self.assertEqual(len(sessions), 0)
        self.vapi.cli("test cnat scanner off")

        #
        # load some flows again and purge
        #
        for translation in self.translations:
            vip = translation.vip
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)
            for src_pgi in range(N_REMOTE_HOSTS):
                for sport in [1234, 1233]:
                    # from client to vip
                    ctx.cnat_send(self.pg0, src_pgi, sport, self.pg2, vip.ip, vip.port)
                    ctx.cnat_expect(self.pg0, src_pgi, sport, self.pg2, 0, 5000)

    def _test_icmp(self):
        #
        # Testing ICMP
        #
        for nbr, translation in enumerate(self.translations):
            vip = translation.vip
            ctx = CnatTestContext(self, translation.iproto, vip.is_v6)

            #
            # NATing ICMP errors
            #
            ctx.cnat_send(self.pg0, 0, 1234, self.pg1, vip.ip, vip.port)
            dst_port = translation.paths[0][DST].port
            ctx.cnat_expect(self.pg0, 0, 1234, self.pg1, nbr, dst_port)
            ctx.cnat_send_icmp_return_error().cnat_expect_icmp_error_return()

            #
            # ICMP errors with no VIP associated should not be
            # modified
            #
            ctx.cnat_send(self.pg0, 0, 1234, self.pg2, 0, vip.port)
            dst_port = translation.paths[0][DST].port
            ctx.cnat_expect(self.pg0, 0, 1234, self.pg2, 0, vip.port)
            ctx.cnat_send_icmp_return_error().cnat_expect_icmp_error_return()

    def _make_multi_backend_translations(self, flags=0):
        self.translations = []
        self.mbtranslations = []
        self.mbtranslations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30.0.0.5", port=5555, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=False),
                    ),
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=0, port=4005, is_v6=False),
                    ),
                ],
                0x03,  # hash only on dst ip and src ip
            ).add_vpp_config(flags)
        )
        self.mbtranslations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30.0.0.6", port=5555, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=1, port=4006, is_v6=False),
                    ),
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=1, port=4007, is_v6=False),
                    ),
                ],
                0x08,  # hash only on dst port
            ).add_vpp_config(flags)
        )

    def _make_remote_backend_translation_v4(self, flags=0):
        self.translations = []
        self.mbtranslations = []
        self.translations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30.0.0.7", port=7777, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(ip="2.2.2.2", port=4001, is_v6=False),
                    )
                ],
                0x9F,
            ).add_vpp_config(flags)
        )

    def _make_translations_v4(self, flags=0):
        self.translations = []
        self.mbtranslations = []
        self.translations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30.0.0.1", port=5555, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=False),
                    )
                ],
                0x9F,
            ).add_vpp_config(flags)
        )
        self.translations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30.0.0.2", port=5554, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=1, port=4002, is_v6=False),
                    )
                ],
                0x9F,
            ).add_vpp_config(flags)
        )
        self.translations.append(
            Translation(
                self,
                UDP,
                Endpoint(ip="30.0.0.2", port=5553, is_v6=False),
                [
                    (
                        Endpoint(is_v6=False),
                        Endpoint(pg=self.pg1, pgi=2, port=4003, is_v6=False),
                    )
                ],
                0x9F,
            ).add_vpp_config(flags)
        )

    def _make_translations_v6(self):
        self.translations = []
        self.mbtranslations = []
        self.translations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30::1", port=5555, is_v6=True),
                [
                    (
                        Endpoint(is_v6=True),
                        Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=True),
                    )
                ],
                0x9F,
            ).add_vpp_config()
        )
        self.translations.append(
            Translation(
                self,
                TCP,
                Endpoint(ip="30::2", port=5554, is_v6=True),
                [
                    (
                        Endpoint(is_v6=True),
                        Endpoint(pg=self.pg1, pgi=1, port=4002, is_v6=True),
                    )
                ],
                0x9F,
            ).add_vpp_config()
        )
        self.translations.append(
            Translation(
                self,
                UDP,
                Endpoint(ip="30::2", port=5553, is_v6=True),
                [
                    (
                        Endpoint(is_v6=True),
                        Endpoint(pg=self.pg1, pgi=2, port=4003, is_v6=True),
                    )
                ],
                0x9F,
            ).add_vpp_config()
        )

    def test_icmp4(self):
        # """ CNat Translation icmp v4 """
        self._make_translations_v4()
        self._test_icmp()

    def test_icmp6(self):
        # """ CNat Translation icmp v6 """
        self._make_translations_v6()
        self._test_icmp()

    def test_cnat6(self):
        # """ CNat Translation ipv6 """
        self._make_translations_v6()
        self.cnat_translation()

    def test_cnat4(self):
        # """ CNat Translation ipv4 """
        self._make_translations_v4()
        self.cnat_translation()

    def test_cnat_with_encap(self):
        # """ CNat Translation ENCAP """
        self._make_remote_backend_translation_v4(CNAT_TR_FLAG_NO_CLIENT)
        self.cnat_enable_features()
        self.make_encap()
        self.cnat_encap()
        self.cnat_enable_features(0)

    def test_cnat_snat_excluded_with_encap(self):
        """CNAT output must not SNAT an already encapsulated packet"""
        self.translations = []
        self.mbtranslations = []
        self.cnat_enable_features()
        tun, rtun, route, rroute = self.make_encap()

        policies = VppEnum.vl_api_cnat_snat_policies_t
        policy_tables = VppEnum.vl_api_cnat_snat_policy_table_t
        exclude_prefix = ip_network(f"{self.pg2.remote_hosts[0].ip4}/24", strict=False)

        self.vapi.cnat_set_snat_addresses(
            snat_ip4="4.4.4.4",
            sw_if_index=INVALID_INDEX,
        )
        self.vapi.cnat_set_snat_policy(policy=policies.CNAT_POLICY_IF_PFX)
        self.vapi.cnat_snat_policy_add_del_if(
            sw_if_index=self.pg0.sw_if_index,
            is_add=1,
            table=policy_tables.CNAT_POLICY_INCLUDE_V4,
        )
        self.vapi.cnat_snat_policy_add_del_exclude_pfx(prefix=exclude_prefix, is_add=1)

        try:
            ctx = CnatTestContext(self, UDP, is_v6=False)
            ctx.cnat_send(self.pg0, "3.3.3.3", 1234, self.pg2, "2.2.2.2", 4455)
            ctx.cnat_expect(self.pg1, 0, 1234, self.pg2, 0, 4455)
        finally:
            self.vapi.cnat_snat_policy_add_del_exclude_pfx(
                prefix=exclude_prefix, is_add=0
            )
            self.vapi.cnat_snat_policy_add_del_if(
                sw_if_index=self.pg0.sw_if_index,
                is_add=0,
                table=policy_tables.CNAT_POLICY_INCLUDE_V4,
            )
            self.vapi.cnat_set_snat_addresses(sw_if_index=INVALID_INDEX)
            self.cnat_enable_features(0)
            route.remove_vpp_config()
            rroute.remove_vpp_config()
            self.vapi.ipip_del_tunnel(sw_if_index=tun.sw_if_index)
            self.vapi.ipip_del_tunnel(sw_if_index=rtun.sw_if_index)
            self.assertNotIn("Hash table 'snat prefixes'", self.vapi.cli("show bihash"))

    def test_cnat_with_encap_vxlan(self):
        # """ CNat Translation ENCAP """
        self._make_remote_backend_translation_v4(CNAT_TR_FLAG_NO_CLIENT)
        self.cnat_enable_features()
        self.make_encap_vxlan()
        self.cnat_encap_vxlan()
        self.cnat_enable_features(0)

    def test_fib_delete_translation(self):
        # """ CNat Translation deletion """
        self._make_translations_v4()
        self.cnat_enable_features()  # this is needed for init
        self.cnat_delete()
        self.cnat_enable_features(0)
        self._make_translations_v4()  # this is done for teardown to work properly

    def test_delete_translation(self):
        # """ CNat Translation deletion """
        self._make_translations_v4(CNAT_TR_FLAG_NO_CLIENT)
        self.cnat_enable_features()
        self.cnat_delete()
        self.cnat_enable_features(0)
        self._make_translations_v4(
            CNAT_TR_FLAG_NO_CLIENT
        )  # this is done for teardown to work properly

    def test_fib_update_translation(self):
        # """ CNat Translation update """
        self._make_multi_backend_translations()
        self.cnat_enable_features()  # this is needed for init
        self.cnat_update()
        self.cnat_enable_features(0)

    def test_update_translation(self):
        # """ CNat Translation update """
        self._make_multi_backend_translations(CNAT_TR_FLAG_NO_CLIENT)
        self.cnat_enable_features()
        self.cnat_update()
        self.cnat_enable_features(0)

    def test_cnat_fhc(self):
        # """ CNat Translation flow hash config """
        self._make_multi_backend_translations()
        self.cnat_fhc_translation()


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatTranslationCLI(CnatCommonTestCase):
    """CNat translation CLI validation"""

    def test_cnat_cli_translation_validation(self):
        # The CLI defaults to the default load-balancing algorithm when no
        # algorithm is specified and rejects add commands without a VIP/real.
        before_ids = {t.translation.id for t in self.vapi.cnat_translation_dump()}

        try:
            self.vapi.cli(
                "cnat translation add proto tcp vip 30.0.0.99 5555 "
                "to ->20.0.0.1 4000"
            )
            created = [
                t
                for t in self.vapi.cnat_translation_dump()
                if t.translation.id not in before_ids
            ]
            self.assertEqual(len(created), 1)
            translation_id = created[0].translation.id
            translation_lines = [
                line
                for line in self.vapi.cli("show cnat translation").splitlines()
                if line.startswith(f"[{translation_id}]")
            ]
            self.assertEqual(len(translation_lines), 1)
            self.assertIn("lb:default", translation_lines[0])

            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli("cnat translation add proto tcp to ->20.0.0.2 4000")
            after_ids = {t.translation.id for t in self.vapi.cnat_translation_dump()}
            self.assertEqual(after_ids, before_ids | {translation_id})
        finally:
            for t in self.vapi.cnat_translation_dump():
                if t.translation.id not in before_ids:
                    self.vapi.cnat_translation_del(id=t.translation.id)

    def test_cnat_cli_snat_policy_delete(self):
        """CNat default snat policy delete and re-add"""
        self.vapi.cli("set cnat snat-policy addr 192.0.2.1")
        self.assertIn("192.0.2.1", self.vapi.cli("show cnat snat-policy"))

        # no address deletes the policy, including as the default
        self.vapi.cli("set cnat snat-policy addr 0.0.0.0")
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("show cnat snat-policy")

        self.vapi.cli("set cnat snat-policy addr 192.0.2.2")
        show = self.vapi.cli("show cnat snat-policy")
        self.assertIn("192.0.2.2", show)
        self.assertNotIn("192.0.2.1", show)

        # a fib without its own policy can't delete the default
        with self.vapi.assert_negative_api_retval():
            self.vapi.cnat_set_snat_addresses_v2(
                fwd_fib_index=5, ret_fib_index=0, sw_if_index=INVALID_INDEX
            )
        self.assertIn("192.0.2.2", self.vapi.cli("show cnat snat-policy"))
        self.vapi.cli("set cnat snat-policy addr 0.0.0.0")


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatSourceNAT(CnatCommonTestCase):
    """CNat Source NAT"""

    @classmethod
    def setUpClass(cls):
        super(TestCNatSourceNAT, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestCNatSourceNAT, cls).tearDownClass()

    def _enable_disable_snat(self, is_enable=True):
        self.vapi.cnat_set_snat_addresses(
            snat_ip4=self.pg2.remote_hosts[0].ip4 if is_enable else None,
            snat_ip6=self.pg2.remote_hosts[0].ip6 if is_enable else None,
            sw_if_index=INVALID_INDEX,
        )
        self.vapi.feature_enable_disable(
            enable=1 if is_enable else 0,
            arc_name="ip6-unicast",
            feature_name="cnat-snat-ip6",
            sw_if_index=self.pg0.sw_if_index,
        )
        self.vapi.feature_enable_disable(
            enable=1 if is_enable else 0,
            arc_name="ip4-unicast",
            feature_name="cnat-snat-ip4",
            sw_if_index=self.pg0.sw_if_index,
        )

        if is_enable:
            policie_tbls = VppEnum.vl_api_cnat_snat_policy_table_t
            self.vapi.cnat_set_snat_policy(
                policy=VppEnum.vl_api_cnat_snat_policies_t.CNAT_POLICY_IF_PFX
            )
            for i in self.pg_interfaces:
                self.vapi.cnat_snat_policy_add_del_if(
                    sw_if_index=i.sw_if_index,
                    is_add=1 if is_enable else 0,
                    table=policie_tbls.CNAT_POLICY_INCLUDE_V6,
                )
                self.vapi.cnat_snat_policy_add_del_if(
                    sw_if_index=i.sw_if_index,
                    is_add=1 if is_enable else 0,
                    table=policie_tbls.CNAT_POLICY_INCLUDE_V4,
                )

    def setUp(self):
        super(TestCNatSourceNAT, self).setUp()

        self.create_pg_interfaces(range(3))
        self.pg1.generate_remote_hosts(2)

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()
            i.configure_ipv6_neighbors()
            i.configure_ipv4_neighbors()

        self._enable_disable_snat(is_enable=True)

    def tearDown(self):
        self._enable_disable_snat(is_enable=False)

        self.vapi.cnat_session_purge()
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super(TestCNatSourceNAT, self).tearDown()

    def test_snat_v6(self):
        # """ CNat Source Nat v6 """
        self.sourcenat_test_tcp_udp_conf(TCP, is_v6=True)
        self.sourcenat_test_tcp_udp_conf(UDP, is_v6=True)
        self.sourcenat_test_icmp_echo_conf(is_v6=True)
        self.sourcenat_test_icmp_traceroute_conf(is_v6=True)

    def test_snat_v4(self):
        # """ CNat Source Nat v4 """
        self.sourcenat_test_tcp_udp_conf(TCP)
        self.sourcenat_test_tcp_udp_conf(UDP)
        self.sourcenat_test_icmp_echo_conf()
        self.sourcenat_test_icmp_traceroute_conf()

    def sourcenat_test_icmp_echo_conf(self, is_v6=False):
        ctx = CnatTestContext(self, ICMP, is_v6=is_v6)
        # 8 is ICMP type echo (v4 only)
        ctx.cnat_send(self.pg0, 0, 0xFEED, self.pg1, 0, 8)
        ctx.cnat_expect(self.pg2, 0, None, self.pg1, 0, 8)
        ctx.cnat_send_return().cnat_expect_return()
        # check for unknown return session
        # expire all sessions and send return: this should be dropped as
        # unknown return session
        node = "/err/ip%d-cnat-return/unknown session" % (6 if is_v6 else 4)
        self.vapi.cnat_session_purge()
        err = self.statistics.get_err_counter(node)
        try:
            ctx.cnat_send_return()
        except:
            pass
        err = self.statistics.get_err_counter(node) - err
        self.assertEqual(err, N_PKTS)

    def sourcenat_test_icmp_traceroute_conf(self, is_v6=False):
        # IPv4 ICMP
        if not is_v6:
            # Create an ICMP traceroute packet with TTL set to 1.
            # The CNAT translates the packet, but the NATted packet is dropped
            # due to the TTL of 1. An ICMP Time Exceeded message is sent
            # to the source (which is the NATted address).
            # The packet will be translated once more to the original
            # source IP address.

            icmp = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(
                    ttl=1,
                    src=self.pg0.remote_hosts[0].ip4,
                    dst=self.pg1.remote_hosts[0].ip4,
                )
                / ICMP(id=0xFEED, type=8)  # ICMP Type Echo Request
                / Raw()
            )

            self.rxs = self.send_and_expect(self.pg0, icmp, self.pg0)

            for rx in self.rxs:
                self.assert_packet_checksums_valid(rx)
                self.assertEqual(rx[IP].dst, self.pg0.remote_hosts[0].ip4)
                self.assertEqual(rx[IP].src, "172.16.1.1")
                self.assertEqual(rx[ICMP].type, 11)  # ICMP Type 11 (Time Exceeded)
                self.assertEqual(
                    rx[ICMP].code, 0
                )  # ICMP Code 0 (TTL Zero During Transit)
                inner = rx[ICMP].payload
                self.assertEqual(inner[IPerror].src, self.pg0.remote_hosts[0].ip4)
                self.assertEqual(inner[IPerror].dst, self.pg1.remote_hosts[0].ip4)
                self.assertEqual(inner[ICMPerror].type, 8)  # ICMP Echo Request
                self.assertEqual(inner[ICMPerror].id, 0xFEED)

            # source ---> NATted Transit ---> Transit 2 ... ---> Transit N ---> Destination
            # Simulate an ICMP Time Exceeded message arriving at the NATted Transit
            # from the Transit N-2 node. This occurs because the NATted packet
            # is dropped due to a TTL of 1.
            # An ICMP Time Exceeded message is sent back to the source
            # (initially the NATted address). The CNAT then translates the message
            # back to the original source IP address.

            # For ICMP based traffic, snat session uses identifier for session key.
            # snat allocates a new identifier. To hit the snat session from Transit N-2
            # to NATed Transit, packet should use snat allocated identifier. To get the
            # snat allocated identifier, echo request will be sent and captured at the
            # destination, taken out the identifier from the packet and use it to set
            # the identifier in the ICMP time exceed packet
            icmp[IP].ttl = 64
            rxs = self.send_and_expect(self.pg0, icmp, self.pg1)

            icmp_error = (
                Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
                / IP(src="172.16.1.1", dst=self.pg2.remote_hosts[0].ip4)
                / ICMP(type=11, code=0)
                / IPerror(
                    src=self.pg2.remote_hosts[0].ip4, dst=self.pg1.remote_hosts[0].ip4
                )
                / ICMPerror(id=rxs[0][ICMP].id, type=8)
                / Raw()
            )

            self.rxs = self.send_and_expect(self.pg1, icmp_error, self.pg0)
            for rx in self.rxs:
                self.assert_packet_checksums_valid(rx)
                self.assertEqual(rx[IP].dst, self.pg0.remote_hosts[0].ip4)
                self.assertEqual(rx[IP].src, "172.16.1.1")
                self.assertEqual(rx[ICMP].type, 11)  # ICMP Type 11 (Time Exceeded)
                self.assertEqual(
                    rx[ICMP].code, 0
                )  # ICMP Code 0 (TTL Zero During Transit)
                inner = rx[ICMP].payload
                self.assertEqual(inner[IPerror].src, self.pg0.remote_hosts[0].ip4)
                self.assertEqual(inner[IPerror].dst, self.pg1.remote_hosts[0].ip4)
                self.assertEqual(inner[ICMPerror].type, 8)  # ICMP Echo Request
                self.assertEqual(inner[ICMPerror].id, 0xFEED)

        # IPv6 ICMPv6
        if is_v6:

            # Create an ICMPv6 traceroute packet with Hop Limit set to 1.
            # The CNAT translates the packet, but the NATted packet is dropped
            # due to the Hop Limit of 1. An ICMPv6 Time Exceeded message is sent
            # back to the source (which is the NATted address).
            # The CNAT translates the message once more to restore
            # the original source IPv6 address.
            icmp6 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IPv6(
                    hlim=1,
                    src=self.pg0.remote_hosts[0].ip6,
                    dst=self.pg1.remote_hosts[0].ip6,
                )
                / ICMPv6EchoRequest(id=0xFEED)
                / Raw()
            )
            self.rxs = self.send_and_expect(self.pg0, icmp6, self.pg0)

            for rx in self.rxs:
                self.assert_packet_checksums_valid(rx)
                self.assertEqual(rx[IPv6].dst, self.pg0.remote_hosts[0].ip6)
                self.assertEqual(rx[IPv6].src, "fd01:1::1")
                self.assertEqual(
                    rx[ICMPv6TimeExceeded].type, 3
                )  # ICMPv6 Type 3 (Time Exceeded)
                self.assertEqual(
                    rx[ICMPv6TimeExceeded].code, 0
                )  # ICMPv6 Code 0 (TTL Zero During Transit)
                inner = rx[ICMPv6TimeExceeded].payload
                self.assertEqual(inner[IPerror6].src, self.pg0.remote_hosts[0].ip6)
                self.assertEqual(inner[IPerror6].dst, self.pg1.remote_hosts[0].ip6)
                self.assertEqual(
                    inner[ICMPv6EchoRequest].type, 128
                )  # ICMPv6 Echo Request
                self.assertEqual(inner[ICMPv6EchoRequest].id, 0xFEED)

    def sourcenat_test_tcp_udp_conf(self, L4PROTO, is_v6=False):
        ctx = CnatTestContext(self, L4PROTO, is_v6)
        # we should source NAT
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 0, 6661)
        ctx.cnat_expect(self.pg2, 0, None, self.pg1, 0, 6661)
        ctx.cnat_send_return().cnat_expect_return()

        # exclude dst address of pg1.1 from snat
        if is_v6:
            exclude_prefix = ip_network(
                "%s/100" % self.pg1.remote_hosts[1].ip6, strict=False
            )
        else:
            exclude_prefix = ip_network(
                "%s/16" % self.pg1.remote_hosts[1].ip4, strict=False
            )

        # add remote host to exclude list
        self.vapi.cnat_snat_policy_add_del_exclude_pfx(prefix=exclude_prefix, is_add=1)

        # We should not source NAT the id=1
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 1, 6661)
        ctx.cnat_expect(self.pg0, 0, 1234, self.pg1, 1, 6661)
        ctx.cnat_send_return().cnat_expect_return()

        # But we should source NAT the id=0
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 0, 6661)
        ctx.cnat_expect(self.pg2, 0, None, self.pg1, 0, 6661)
        ctx.cnat_send_return().cnat_expect_return()

        # remove remote host from exclude list
        self.vapi.cnat_snat_policy_add_del_exclude_pfx(prefix=exclude_prefix, is_add=0)
        self.vapi.cnat_session_purge()

        # We should source NAT again
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 1, 6661)
        ctx.cnat_expect(self.pg2, 0, None, self.pg1, 1, 6661)
        ctx.cnat_send_return().cnat_expect_return()

        # test return ICMP error nating
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, 1, 6661)
        ctx.cnat_expect(self.pg2, 0, None, self.pg1, 1, 6661)
        ctx.cnat_send_icmp_return_error().cnat_expect_icmp_error_return()

        self.vapi.cnat_session_purge()

    def test_snat_limit(self):
        """CNAT Source Nat sessions limit"""
        # this tests both hitting max-session and max-session-per-vrf, as we
        # have 1 vrf for ipv4 and a different one for ipv6

        n_pkts = N_SESSIONS_MAX + 10
        p4 = [
            (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                / UDP(sport=4000, dport=5000 + i)
                / Raw("\xa5" * 100)
            )
            for i in range(n_pkts)
        ]
        p6 = [
            (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IPv6(src=self.pg0.remote_ip6, dst=self.pg1.remote_ip6)
                / UDP(sport=4000, dport=5000 + i)
                / Raw("\xa5" * 100)
            )
            for i in range(n_pkts)
        ]

        # start from a clean state...
        self.vapi.cnat_session_purge()
        node4 = "/err/cnat-snat-ip4/session allocation failure"
        node6 = "/err/cnat-snat-ip6/session allocation failure"
        err4 = self.statistics.get_err_counter(node4)
        err6 = self.statistics.get_err_counter(node6)

        # when sending IPv4 traffic, we can send up to N_SESSIONS_PER_VRF
        # packets
        self.send_and_expect(self.pg0, p4, self.pg1, n_rx=N_SESSIONS_PER_VRF)
        # when sending IPv6 traffic, we can only send up to N_SESSIONS_MAX-1 as
        # IPv4 traffic already consumed sessions, and session 0 is always
        # pre-allocated
        self.send_and_expect(
            self.pg0, p6, self.pg1, n_rx=N_SESSIONS_MAX - N_SESSIONS_PER_VRF - 1
        )
        self.vapi.cnat_session_purge()
        # once everything expired, sessions should go through again
        self.send_and_expect(self.pg0, p4[-10:] + p6[-10:], self.pg1)

        # make sure we record drops as session alloc failures
        err4 = self.statistics.get_err_counter(node4) - err4
        err6 = self.statistics.get_err_counter(node6) - err6
        self.assertEqual(err4, n_pkts - N_SESSIONS_PER_VRF)
        self.assertEqual(err6, n_pkts - N_SESSIONS_MAX + N_SESSIONS_PER_VRF + 1)

        self.vapi.cnat_session_purge()


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatDHCP(CnatCommonTestCase):
    """CNat DHCP"""

    @classmethod
    def setUpClass(cls):
        super(TestCNatDHCP, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestCNatDHCP, cls).tearDownClass()

    def tearDown(self):
        for i in self.pg_interfaces:
            i.admin_down()
        super(TestCNatDHCP, self).tearDown()

    def make_addr(self, sw_if_index, addr_id, is_v6):
        if is_v6:
            return "fd01:%x::%u" % (sw_if_index, addr_id + 1)
        return "172.16.%u.%u" % (sw_if_index, addr_id)

    def make_prefix(self, sw_if_index, addr_id, is_v6):
        if is_v6:
            return "%s/128" % self.make_addr(sw_if_index, addr_id, is_v6)
        return "%s/32" % self.make_addr(sw_if_index, addr_id, is_v6)

    def check_resolved(self, tr, addr_id, is_v6=False):
        qt = tr.query_vpp_config()
        self.assertEqual(
            str(qt.vip.addr), self.make_addr(tr.vip.sw_if_index, addr_id, is_v6)
        )
        self.assertEqual(len(qt.paths), len(tr.paths))
        for path_tr, path_qt in zip(tr.paths, qt.paths):
            src_qt = path_qt.src_ep
            dst_qt = path_qt.dst_ep
            src_tr, dst_tr = path_tr
            self.assertEqual(
                str(src_qt.addr), self.make_addr(src_tr.sw_if_index, addr_id, is_v6)
            )
            self.assertEqual(
                str(dst_qt.addr), self.make_addr(dst_tr.sw_if_index, addr_id, is_v6)
            )

    def add_del_address(self, pg, addr_id, is_add=True, is_v6=False):
        self.vapi.sw_interface_add_del_address(
            sw_if_index=pg.sw_if_index,
            prefix=self.make_prefix(pg.sw_if_index, addr_id, is_v6),
            is_add=1 if is_add else 0,
        )

    def _test_dhcp_v46(self, is_v6):
        self.create_pg_interfaces(range(4))
        for i in self.pg_interfaces:
            i.admin_up()
        paths = [
            (Endpoint(pg=self.pg1, is_v6=is_v6), Endpoint(pg=self.pg2, is_v6=is_v6)),
            (Endpoint(pg=self.pg1, is_v6=is_v6), Endpoint(pg=self.pg3, is_v6=is_v6)),
        ]
        ep = Endpoint(pg=self.pg0, is_v6=is_v6)
        t = Translation(self, TCP, ep, paths, 0x9F).add_vpp_config()
        # Add an address on every interface
        # and check it is reflected in the cnat config
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=0, is_add=True, is_v6=is_v6)
        self.check_resolved(t, addr_id=0, is_v6=is_v6)
        # Add a new address on every interface, remove the old one
        # and check it is reflected in the cnat config
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=1, is_add=True, is_v6=is_v6)
            self.add_del_address(pg, addr_id=0, is_add=False, is_v6=is_v6)
        self.check_resolved(t, addr_id=1, is_v6=is_v6)
        # remove the configuration
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=1, is_add=False, is_v6=is_v6)
        t.remove_vpp_config()

    def test_dhcp_v4(self):
        self._test_dhcp_v46(False)

    def test_dhcp_v6(self):
        self._test_dhcp_v46(True)

    def test_dhcp_snat(self):
        self.create_pg_interfaces(range(1))
        for i in self.pg_interfaces:
            i.admin_up()
        self.vapi.cnat_set_snat_addresses(sw_if_index=self.pg0.sw_if_index)
        # Add an address on every interface
        # and check it is reflected in the cnat config
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=0, is_add=True, is_v6=False)
            self.add_del_address(pg, addr_id=0, is_add=True, is_v6=True)
        r = self.vapi.cnat_get_snat_addresses()
        self.assertEqual(
            str(r.snat_ip4),
            self.make_addr(self.pg0.sw_if_index, addr_id=0, is_v6=False),
        )
        self.assertEqual(
            str(r.snat_ip6), self.make_addr(self.pg0.sw_if_index, addr_id=0, is_v6=True)
        )
        # Add a new address on every interface, remove the old one
        # and check it is reflected in the cnat config
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=1, is_add=True, is_v6=False)
            self.add_del_address(pg, addr_id=1, is_add=True, is_v6=True)
            self.add_del_address(pg, addr_id=0, is_add=False, is_v6=False)
            self.add_del_address(pg, addr_id=0, is_add=False, is_v6=True)
        r = self.vapi.cnat_get_snat_addresses()
        self.assertEqual(
            str(r.snat_ip4),
            self.make_addr(self.pg0.sw_if_index, addr_id=1, is_v6=False),
        )
        self.assertEqual(
            str(r.snat_ip6), self.make_addr(self.pg0.sw_if_index, addr_id=1, is_v6=True)
        )
        # remove the configuration
        for pg in self.pg_interfaces:
            self.add_del_address(pg, addr_id=1, is_add=False, is_v6=False)
            self.add_del_address(pg, addr_id=1, is_add=False, is_v6=True)
        self.vapi.cnat_set_snat_addresses(sw_if_index=INVALID_INDEX)

    def _test_dhcp_snat_output_drops_unresolved_address(self, is_v6):
        self.create_pg_interfaces(range(3))

        for pg in self.pg_interfaces:
            pg.admin_up()

        self.pg0.generate_remote_hosts(1)
        self.pg1.generate_remote_hosts(1)

        for pg in (self.pg0, self.pg1):
            if is_v6:
                pg.config_ip6()
                pg.resolve_ndp()
            else:
                pg.config_ip4()
                pg.resolve_arp()

        snat_addr = self.make_addr(self.pg2.sw_if_index, 0, is_v6=is_v6)
        snat_configured = False
        snat_address_present = False
        enabled_interfaces = []

        try:
            # Configure interface-based SNAT before pg2 has an address.
            self.vapi.cnat_set_snat_addresses(
                sw_if_index=self.pg2.sw_if_index,
            )
            snat_configured = True

            # Resolve the SNAT endpoint and retain the resolver watch.
            self.add_del_address(
                self.pg2,
                addr_id=0,
                is_add=True,
                is_v6=is_v6,
            )
            snat_address_present = True

            # cnat-lookup-ip{4,6} sets b->flow_id on ingress, while
            # cnat-output-ip{4,6} processes the output SNAT rewrite. A single
            # feature_cnat_enable_disable arms both address families.
            for pg in (self.pg0, self.pg1):
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=pg.sw_if_index,
                    enable_disable=True,
                )
                enabled_interfaces.append(pg)

            ip_layer = IPv6 if is_v6 else IP

            def make_packet(sport):
                src_host = self.pg0.remote_hosts[0]
                dst_host = self.pg1.remote_hosts[0]
                if is_v6:
                    ip = IPv6(src=src_host.ip6, dst=dst_host.ip6)
                else:
                    ip = IP(src=src_host.ip4, dst=dst_host.ip4)
                return (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / ip
                    / UDP(sport=sport, dport=6661)
                    / Raw()
                )

            # Confirm that the output feature initially performs SNAT. The
            # source check, not the packet count, is what keeps the negative
            # leg below honest: an unresolved neighbour would put an NS on pg1
            # (is_ipv6_misc does not filter NS), satisfying len(rxs) == 1.
            rxs = self.send_and_expect(
                self.pg0,
                make_packet(1234),
                self.pg1,
            )
            self.assertEqual(len(rxs), 1)
            self.assertEqual(rxs[0][ip_layer].src, snat_addr)

            self.vapi.cnat_session_purge()

            # Removing the last address clears RESOLVED but leaves ce_ip cached.
            self.add_del_address(
                self.pg2,
                addr_id=0,
                is_add=False,
                is_v6=is_v6,
            )
            snat_address_present = False

            # A new flow must not use the stale cached address.
            self.send_and_assert_no_replies(
                self.pg0,
                make_packet(1235),
                self.pg1,
            )
        finally:
            for pg in reversed(enabled_interfaces):
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=pg.sw_if_index,
                    enable_disable=False,
                )

            if snat_address_present:
                self.add_del_address(
                    self.pg2,
                    addr_id=0,
                    is_add=False,
                    is_v6=is_v6,
                )

            self.vapi.cnat_session_purge()

            if snat_configured:
                self.vapi.cnat_set_snat_addresses(
                    sw_if_index=INVALID_INDEX,
                )

            for pg in (self.pg0, self.pg1):
                if is_v6:
                    pg.unconfig_ip6()
                else:
                    pg.unconfig_ip4()

    def test_dhcp_snat_output_drops_unresolved_address_v4(self):
        self._test_dhcp_snat_output_drops_unresolved_address(False)

    def test_dhcp_snat_output_drops_unresolved_address_v6(self):
        self._test_dhcp_snat_output_drops_unresolved_address(True)


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatVrfAndIcmpFixes(CnatCommonTestCase):
    """CNat VRF client lifecycle, ICMPv6 PMTUD, UDP checksum and purge fixes"""

    vpp_worker_count = 2

    def setUp(self):
        super(TestCNatVrfAndIcmpFixes, self).setUp()
        self.translations = []
        self.create_pg_interfaces(range(3))
        self.pg0.generate_remote_hosts(N_REMOTE_HOSTS)
        self.pg1.generate_remote_hosts(N_REMOTE_HOSTS)
        self.pg2.generate_remote_hosts(N_REMOTE_HOSTS)

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()
            i.configure_ipv4_neighbors()
            i.configure_ipv6_neighbors()

    def tearDown(self):
        self.vapi.cli("test cnat scanner off")
        for translation in self.translations:
            translation.remove_vpp_config()
        self.translations = []
        self.vapi.cnat_session_purge()
        self.assertFalse(self.vapi.cnat_session_dump())

        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super(TestCNatVrfAndIcmpFixes, self).tearDown()

    def test_icmp6_ptb_translation(self):
        """ICMPv6 Packet Too Big (type 2) translation through IPv6 VIP"""
        tr = Translation(
            self,
            TCP,
            Endpoint(ip="30::1", port=5555, is_v6=True),
            [
                (
                    Endpoint(is_v6=True),
                    Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=True),
                )
            ],
            0x9F,
        ).add_vpp_config()
        self.translations.append(tr)

        ctx = CnatTestContext(self, TCP, is_v6=True)
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, tr.vip.ip, tr.vip.port)
        ctx.cnat_expect(self.pg0, 0, 1234, self.pg1, 0, 4001)

        inner_pkt = ctx.rxs[0][IPv6]
        ptb = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IPv6(src=self.pg1.remote_hosts[0].ip6, dst=self.pg0.remote_hosts[0].ip6)
            / ICMPv6PacketTooBig(mtu=1280)
            / inner_pkt
        )
        rxs = self.send_and_expect(self.pg1, [ptb], self.pg0)
        self.assertEqual(len(rxs), 1)
        rx = rxs[0]
        self.assert_packet_checksums_valid(rx)
        self.assertEqual(rx[IPv6].src, "30::1")
        self.assertEqual(rx[IPv6].dst, self.pg0.remote_hosts[0].ip6)
        self.assertEqual(rx[ICMPv6PacketTooBig].mtu, 1280)

        rebuilt_outer = IPv6(bytes(rx[IPv6]))
        del rebuilt_outer[ICMPv6PacketTooBig].cksum
        rebuilt_outer = IPv6(bytes(rebuilt_outer))
        self.assertEqual(
            rx[ICMPv6PacketTooBig].cksum, rebuilt_outer[ICMPv6PacketTooBig].cksum
        )

        inner_raw = bytes(rx[ICMPv6PacketTooBig].payload)
        inner = IPv6(inner_raw)
        self.assertEqual(inner.src, self.pg0.remote_hosts[0].ip6)
        self.assertEqual(inner.dst, "30::1")
        self.assertEqual(inner[TCP].sport, 1234)
        self.assertEqual(inner[TCP].dport, 5555)
        rebuilt_inner = IPv6(inner_raw)
        del rebuilt_inner[TCP].chksum
        rebuilt_inner = IPv6(bytes(rebuilt_inner))
        self.assertEqual(inner[TCP].chksum, rebuilt_inner[TCP].chksum)

    def test_icmp4_short_quote(self):
        """ICMPv4 Fragmentation Needed with classic 8-byte L4 quote"""
        tr = Translation(
            self,
            TCP,
            Endpoint(ip="30.0.0.1", port=5555, is_v6=False),
            [
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=False),
                )
            ],
            0x9F,
        ).add_vpp_config()
        self.translations.append(tr)

        ctx = CnatTestContext(self, TCP, is_v6=False)
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, tr.vip.ip, tr.vip.port)
        ctx.cnat_expect(self.pg0, 0, 1234, self.pg1, 0, 4001)

        short_quote = bytes(ctx.rxs[0][IP])[:28]
        self.assertEqual(len(short_quote), 28)
        frag_needed = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=self.pg1.remote_hosts[0].ip4, dst=self.pg0.remote_hosts[0].ip4)
            / ICMP(type=3, code=4, nexthopmtu=1400)
            / Raw(short_quote)
        )
        rxs = self.send_and_expect(self.pg1, [frag_needed], self.pg0)
        self.assertEqual(len(rxs), 1)
        rx = rxs[0]
        self.assert_packet_checksums_valid(rx)
        self.assertEqual(rx[IP].src, "30.0.0.1")
        self.assertEqual(rx[IP].dst, self.pg0.remote_hosts[0].ip4)
        self.assertEqual(rx[ICMP].type, 3)
        self.assertEqual(rx[ICMP].code, 4)
        self.assertEqual(rx[ICMP].nexthopmtu, 1400)

        rebuilt_outer = IP(bytes(rx[IP]))
        del rebuilt_outer[IP].chksum
        del rebuilt_outer[ICMP].chksum
        rebuilt_outer = IP(bytes(rebuilt_outer))
        self.assertEqual(rx[IP].chksum, rebuilt_outer[IP].chksum)
        self.assertEqual(rx[ICMP].chksum, rebuilt_outer[ICMP].chksum)

        inner_raw = bytes(rx[ICMP].payload)
        self.assertEqual(len(inner_raw), 28)
        inner_ip = IP(inner_raw)
        self.assertEqual(inner_ip.src, self.pg0.remote_hosts[0].ip4)
        self.assertEqual(inner_ip.dst, "30.0.0.1")
        rebuilt_inner_ip = IP(inner_raw)
        del rebuilt_inner_ip[IP].chksum
        rebuilt_inner_ip = IP(bytes(rebuilt_inner_ip))
        self.assertEqual(inner_ip.chksum, rebuilt_inner_ip.chksum)
        inner_sport, inner_dport = struct.unpack("!HH", inner_raw[20:24])
        self.assertEqual(inner_sport, 1234)
        self.assertEqual(inner_dport, 5555)

    def test_udp_zero_checksum_and_rfc768_fold(self):
        """UDP zero checksum stays 0 and computed 0x0000 folds to 0xffff"""
        tr = Translation(
            self,
            UDP,
            Endpoint(ip="30.0.0.2", port=5553, is_v6=False),
            [
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg1, pgi=2, port=4003, is_v6=False),
                )
            ],
            0x9F,
        ).add_vpp_config()
        self.translations.append(tr)

        # 1. Zero UDP checksum must be preserved as 0
        pkt_zero = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.2")
            / UDP(sport=2345, dport=5553, chksum=0)
            / Raw(b"zero-cksum")
        )
        rxs = self.send_and_expect(self.pg0, [pkt_zero], self.pg1)
        self.assertEqual(len(rxs), 1)
        self.assertEqual(rxs[0][IP].dst, self.pg1.remote_hosts[2].ip4)
        self.assertEqual(rxs[0][UDP].dport, 4003)
        self.assertEqual(rxs[0][UDP].chksum, 0)

        # 2. Non-zero UDP checksum folding to 0x0000 after translation must become 0xffff
        base_trans = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst=self.pg1.remote_hosts[2].ip4)
                / UDP(sport=2346, dport=4003)
                / Raw(b"fold\x00\x00")
            )
        )
        fold_val = base_trans[UDP].chksum
        # Adjust the last 2 bytes so the translated checksum folds to 0xffff (raw ~0xffff == 0)
        adj_payload = b"fold" + struct.pack("!H", fold_val)
        pkt_orig_built = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.2")
                / UDP(sport=2346, dport=5553)
                / Raw(adj_payload)
            )
        )
        pkt_trans_built = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst=self.pg1.remote_hosts[2].ip4)
                / UDP(sport=2346, dport=4003)
                / Raw(adj_payload)
            )
        )
        self.assertEqual(pkt_trans_built[UDP].chksum, 0xFFFF)
        self.assertNotEqual(pkt_orig_built[UDP].chksum, 0)

        pkt_fold = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac) / pkt_orig_built
        )
        rxs = self.send_and_expect(self.pg0, [pkt_fold], self.pg1)
        self.assertEqual(len(rxs), 1)
        self.assert_packet_checksums_valid(rxs[0])
        self.assertEqual(rxs[0][UDP].chksum, 0xFFFF)

        # 3. Inner UDP checksum inside ICMPv4 error folding to 0x0000 -> 0xffff
        # Construct forward-flow quote from backend (src=client, dst=backend) with
        # cksum != 0 whose translated form (src=client, dst=VIP) folds to 0xFFFF.
        fwd_base = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.2")
                / UDP(sport=2346, dport=5553)
                / Raw(b"icmp\x00\x00")
            )
        )
        fwd_val = fwd_base[UDP].chksum
        fwd_payload = b"icmp" + struct.pack("!H", fwd_val)
        fwd_expected = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.2")
                / UDP(sport=2346, dport=5553)
                / Raw(fwd_payload)
            )
        )
        fwd_inner = IP(
            bytes(
                IP(src=self.pg0.remote_hosts[0].ip4, dst=self.pg1.remote_hosts[2].ip4)
                / UDP(sport=2346, dport=4003)
                / Raw(fwd_payload)
            )
        )
        self.assertEqual(fwd_expected[UDP].chksum, 0xFFFF)
        self.assertNotEqual(fwd_inner[UDP].chksum, 0)

        icmp_fold = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=self.pg1.remote_hosts[2].ip4, dst=self.pg0.remote_hosts[0].ip4)
            / ICMP(type=3, code=3)
            / fwd_inner
        )
        rxs = self.send_and_expect(self.pg1, [icmp_fold], self.pg0)
        self.assertEqual(len(rxs), 1)
        self.assert_packet_checksums_valid(rxs[0])
        self.assertEqual(rxs[0][IP].src, "30.0.0.2")
        inner_out = IP(bytes(rxs[0][ICMP].payload))
        self.assertEqual(inner_out[IP].dst, "30.0.0.2")
        self.assertEqual(inner_out[UDP].dport, 5553)
        self.assertEqual(inner_out[UDP].chksum, 0xFFFF)

    def test_vip_client_lifecycle_and_session_purge(self):
        """VIP client removal on expiry/purge and translation survival on purge"""
        tr = Translation(
            self,
            TCP,
            Endpoint(ip="30.0.0.1", port=5555, is_v6=False),
            [
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=False),
                )
            ],
            0x9F,
        ).add_vpp_config()
        self.translations.append(tr)

        # 1. cnat_session_purge clears sessions but keeps translation alive
        ctx = CnatTestContext(self, TCP, is_v6=False)
        ctx.cnat_send(self.pg0, 0, 1234, self.pg1, tr.vip.ip, tr.vip.port)
        ctx.cnat_expect(self.pg0, 0, 1234, self.pg1, 0, 4001)
        self.assertEqual(len(self.vapi.cnat_session_dump()), 2)
        self.assertIn("30.0.0.1", self.vapi.cli("show cnat client"))

        self.vapi.cnat_session_purge()
        self.assertEqual(len(self.vapi.cnat_session_dump()), 0)
        self.assertEqual(len(self.vapi.cnat_translation_dump()), 1)

        # Translation still works after purge; delete translation while session lives
        ctx.cnat_send(self.pg0, 0, 1235, self.pg1, tr.vip.ip, tr.vip.port)
        ctx.cnat_expect(self.pg0, 0, 1235, self.pg1, 0, 4001)
        tr.remove_vpp_config()
        self.translations.remove(tr)
        self.assertIn("30.0.0.1", self.vapi.cli("show cnat client"))

        # 2. Scanner expiry releases VIP client refcnt and reaps zombie on main thread
        self.vapi.cli("test cnat scanner on")
        self.virtual_sleep(15)
        self.vapi.cli("test cnat scanner off")
        self.assertEqual(len(self.vapi.cnat_session_dump()), 0)
        clients_out = self.vapi.cli("show cnat client")
        self.assertNotIn("30.0.0.1", clients_out)
        self.assertIn("0 clients", clients_out)

        # 3. With scanner off: updating/overwriting translation and deleting it
        #    keeps clients pinned only while sessions live, then purge reaps both
        #    VIP and SNAT return clients immediately.
        tr_snat = Translation(
            self,
            TCP,
            Endpoint(ip="30.0.0.1", port=5555, is_v6=False),
            [
                (
                    Endpoint(pg=self.pg2, pgi=0, is_v6=False),
                    Endpoint(pg=self.pg1, pgi=0, port=4001, is_v6=False),
                )
            ],
            0x9F,
        ).add_vpp_config()
        self.translations.append(tr_snat)

        ctx.cnat_send(self.pg0, 0, 2222, self.pg1, tr_snat.vip.ip, tr_snat.vip.port)
        ctx.cnat_expect(self.pg2, 0, 2222, self.pg1, 0, 4001)
        clients_out = self.vapi.cli("show cnat client")
        self.assertIn("30.0.0.1", clients_out)
        self.assertIn(self.pg2.remote_hosts[0].ip4, clients_out)

        # Overwrite translation to a different backend port while scanner is off
        tr_snat.paths[0][DST].udpate(pg=self.pg1, pgi=0, port=4002, is_v6=False)
        tr_snat.add_vpp_config()
        ctx.cnat_send(self.pg0, 1, 2223, self.pg1, tr_snat.vip.ip, tr_snat.vip.port)
        ctx.cnat_expect(self.pg2, 0, 2223, self.pg1, 0, 4002)

        tr_snat.remove_vpp_config()
        self.translations.remove(tr_snat)
        clients_out = self.vapi.cli("show cnat client")
        self.assertIn("30.0.0.1", clients_out)
        self.assertIn(self.pg2.remote_hosts[0].ip4, clients_out)

        self.vapi.cnat_session_purge()
        clients_out = self.vapi.cli("show cnat client")
        self.assertNotIn("30.0.0.1", clients_out)
        self.assertNotIn(self.pg2.remote_hosts[0].ip4, clients_out)
        self.assertIn("0 clients", clients_out)


class EndpointV2(object):
    """VRF-aware CNat endpoint (cnat_endpoint_v2)"""

    def __init__(
        self, ip=None, port=0, fib_table=0, sw_if_index=INVALID_INDEX, is_v6=False
    ):
        self.is_v6 = is_v6
        self.ip = ip if ip is not None else ("::" if is_v6 else "0.0.0.0")
        self.port = port
        self.fib_table = fib_table
        self.sw_if_index = sw_if_index

    def _vpp_if_af(self):
        if self.is_v6:
            return VppEnum.vl_api_address_family_t.ADDRESS_IP6
        return VppEnum.vl_api_address_family_t.ADDRESS_IP4

    def encode(self):
        return {
            "addr": self.ip,
            "port": self.port,
            "fib_table": self.fib_table,
            "sw_if_index": self.sw_if_index,
            "if_af": self._vpp_if_af(),
        }


class TranslationV2(VppObject):
    """VRF-aware CNat translation (cnat_translation_update_v2)"""

    def __init__(
        self,
        test,
        iproto,
        vip,
        paths,
        lb_type=0,
        fhc=0,
        flags=0,
        is_real_ip=0,
    ):
        self._test = test
        self.vip = vip
        self.iproto = iproto
        self.paths = paths
        self.lb_type = lb_type
        self.fhc = fhc
        self.flags = flags
        self.is_real_ip = is_real_ip
        self.id = None

    def _vl4_proto(self):
        ip_proto = VppEnum.vl_api_ip_proto_t
        return {
            UDP: ip_proto.IP_API_PROTO_UDP,
            TCP: ip_proto.IP_API_PROTO_TCP,
        }[self.iproto]

    def _encoded_paths(self):
        out = []
        for item in self.paths:
            weight = 1
            if len(item) == 4:
                src, dst, pflags, weight = item
            elif len(item) == 3:
                src, dst, pflags = item
            else:
                src, dst = item
                pflags = 0
            out.append(
                {
                    "src_ep": src.encode(),
                    "dst_ep": dst.encode(),
                    "flags": pflags,
                    "weight": weight,
                }
            )
        return out

    def add_vpp_config(self):
        r = self._test.vapi.cnat_translation_update_v2(
            translation={
                "vip": self.vip.encode(),
                "ip_proto": self._vl4_proto(),
                "is_real_ip": self.is_real_ip,
                "lb_type": self.lb_type,
                "n_paths": len(self.paths),
                "paths": self._encoded_paths(),
                "flow_hash_config": self.fhc,
                "flags": self.flags,
            }
        )
        self._test.registry.register(self, self._test.logger)
        self.id = r.id
        return self

    def remove_vpp_config(self):
        if self.id is not None:
            self._test.vapi.cnat_translation_del(id=self.id)
            self.id = None

    def query_vpp_config(self):
        for t in self._test.vapi.cnat_translation_v2_dump():
            if self.id == t.translation.id:
                return t.translation
        return None


@unittest.skipIf("cnat" in config.excluded_plugins, "Exclude CNAT plugin tests")
class TestCNatVRFTranslation(CnatCommonTestCase):
    """CNat Multi-VRF and Cross-VNI Load Balancing"""

    VRF_A = 101
    VRF_B = 102
    VRF_C = 103

    def setUp(self):
        super(TestCNatVRFTranslation, self).setUp()

        self.tables = []
        for tid in (self.VRF_A, self.VRF_B, self.VRF_C):
            for is_ip6 in (False, True):
                tbl = VppIpTable(self, tid, is_ip6=is_ip6).add_vpp_config()
                self.tables.append(tbl)

        self.create_pg_interfaces(range(4))
        # pg0 in default VRF 0 (external / internet clients)
        self.pg0.admin_up()
        self.pg0.generate_remote_hosts(4)
        self.pg0.config_ip4()
        self.pg0.resolve_arp()
        self.pg0.config_ip6()
        self.pg0.resolve_ndp()
        self.pg0.configure_ipv4_neighbors()
        self.pg0.configure_ipv6_neighbors()

        # pg1 (VRF 101), pg2 (VRF 102), pg3 (VRF 103) ALL share identical overlapping
        # 10.0.0.0/24 and fd00:10::/64 subnets and NO route back to VRF 0 (air-gapped).
        self.project_neighbors = []
        vrf_specs = [
            (self.pg1, self.VRF_A, 1),
            (self.pg2, self.VRF_B, 2),
            (self.pg3, self.VRF_C, 3),
        ]
        for pg, tid, tag in vrf_specs:
            pg.set_table_ip4(tid)
            pg.set_table_ip6(tid)
            pg.admin_up()
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pg.sw_if_index, is_add=1, prefix="10.0.0.1/24"
            )
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pg.sw_if_index, is_add=1, prefix="fd00:10::1/64"
            )
            for host_id in (11, 12, 15):
                mac = f"02:{tag:02x}:00:00:00:{host_id:02d}"
                n4 = VppNeighbor(
                    self, pg.sw_if_index, mac, f"10.0.0.{host_id}"
                ).add_vpp_config()
                n6 = VppNeighbor(
                    self, pg.sw_if_index, mac, f"fd00:10::{host_id}"
                ).add_vpp_config()
                self.project_neighbors.extend([n4, n6])

    def tearDown(self):
        self.vapi.cnat_session_purge()
        self.assertFalse(self.vapi.cnat_session_dump())

        for n in reversed(self.project_neighbors):
            n.remove_vpp_config()

        for pg in (self.pg1, self.pg2, self.pg3):
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pg.sw_if_index, is_add=0, prefix="10.0.0.1/24"
            )
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pg.sw_if_index, is_add=0, prefix="fd00:10::1/64"
            )
            pg.set_table_ip4(0)
            pg.set_table_ip6(0)
            pg.admin_down()

        self.pg0.unconfig_ip4()
        self.pg0.unconfig_ip6()
        self.pg0.admin_down()

        for tbl in reversed(self.tables):
            tbl.remove_vpp_config()

        super(TestCNatVRFTranslation, self).tearDown()

    def test_vrf_overlapping_backends_airgapped_v4(self):
        """Overlapping 10.0.0.11:8080 backends in air-gapped VRFs (IPv4 + ICMP err)"""
        tr_a = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.1", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()
        tr_b = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.2", port=80, fib_table=0),
            [
                (
                    # Also verify using the gateway/BVI own IP (10.0.0.1) as src_ep via FIB interpose!
                    EndpointV2(ip="10.0.0.1", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
        ).add_vpp_config()

        try:
            client_ip = self.pg0.remote_hosts[0].ip4
            # Both flows use identical client IP & source port 12345 toward two VIPs
            for vip_ip, dst_pg, backend_mac, snat_ip in [
                ("30.0.0.1", self.pg1, "02:01:00:00:00:11", "10.0.0.250"),
                ("30.0.0.2", self.pg2, "02:02:00:00:00:11", "10.0.0.1"),
            ]:
                pkt = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=client_ip, dst=vip_ip)
                    / TCP(sport=12345, dport=80)
                    / Raw(b"hello-vrf")
                )
                rxs = self.send_and_expect(self.pg0, pkt * 4, dst_pg)
                for rx in rxs:
                    self.assert_packet_checksums_valid(rx)
                    self.assertEqual(rx[Ether].dst, backend_mac)
                    self.assertEqual(rx[IP].src, snat_ip)
                    self.assertEqual(rx[IP].dst, "10.0.0.11")
                    self.assertEqual(rx[TCP].dport, 8080)
                alloc_sport = rxs[0][TCP].sport

                # Reply from air-gapped VRF (no route to table 0!) must return to pg0 in table 0
                rep = (
                    Ether(src=backend_mac, dst=dst_pg.local_mac)
                    / IP(src="10.0.0.11", dst=snat_ip)
                    / TCP(sport=8080, dport=alloc_sport)
                    / Raw(b"reply-vrf")
                )
                ret_rxs = self.send_and_expect(dst_pg, rep * 4, self.pg0)
                for rx in ret_rxs:
                    self.assert_packet_checksums_valid(rx)
                    self.assertEqual(rx[IP].src, vip_ip)
                    self.assertEqual(rx[IP].dst, client_ip)
                    self.assertEqual(rx[TCP].sport, 80)
                    self.assertEqual(rx[TCP].dport, 12345)

                # Reverse ICMP error from air-gapped VRF must also return to pg0 in table 0
                icmp_err = (
                    Ether(src=backend_mac, dst=dst_pg.local_mac)
                    / IP(src="10.0.0.11", dst=snat_ip)
                    / ICMP(type=11, code=0)
                    / rxs[0][IP]
                )
                err_rxs = self.send_and_expect(dst_pg, icmp_err * 2, self.pg0)
                for rx in err_rxs:
                    self.assert_packet_checksums_valid(rx)
                    self.assertEqual(rx[IP].dst, client_ip)
                    self.assertEqual(rx[ICMP][IPerror].src, client_ip)
                    self.assertEqual(rx[ICMP][IPerror].dst, vip_ip)

            # Non-CNAT ping directly to gateway IP 10.0.0.1 in VRF_B must still pass through cc_parent!
            ping_gw = (
                Ether(src="02:02:00:00:00:11", dst=self.pg2.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.1")
                / ICMP(type=8, id=999, seq=1)
            )
            gw_rxs = self.send_and_expect(self.pg2, [ping_gw], self.pg2)
            self.assertEqual(gw_rxs[0][IP].src, "10.0.0.1")
            self.assertEqual(gw_rxs[0][IP].dst, "10.0.0.11")
            self.assertEqual(gw_rxs[0][ICMP].type, 0)
        finally:
            tr_a.remove_vpp_config()
            tr_b.remove_vpp_config()

    def test_vrf_overlapping_backends_airgapped_v6(self):
        """Overlapping fd00:10::11:8080 backends in air-gapped VRFs (IPv6)"""
        tr_a = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="2001:db8::1", port=80, fib_table=0, is_v6=True),
            [
                (
                    EndpointV2(
                        ip="fd00:10::250", port=0, fib_table=self.VRF_A, is_v6=True
                    ),
                    EndpointV2(
                        ip="fd00:10::11", port=8080, fib_table=self.VRF_A, is_v6=True
                    ),
                )
            ],
        ).add_vpp_config()
        tr_b = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="2001:db8::2", port=80, fib_table=0, is_v6=True),
            [
                (
                    EndpointV2(
                        ip="fd00:10::250", port=0, fib_table=self.VRF_B, is_v6=True
                    ),
                    EndpointV2(
                        ip="fd00:10::11", port=8080, fib_table=self.VRF_B, is_v6=True
                    ),
                )
            ],
        ).add_vpp_config()

        try:
            client_ip6 = self.pg0.remote_hosts[0].ip6
            for vip_ip, dst_pg, backend_mac in [
                ("2001:db8::1", self.pg1, "02:01:00:00:00:11"),
                ("2001:db8::2", self.pg2, "02:02:00:00:00:11"),
            ]:
                pkt = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IPv6(src=client_ip6, dst=vip_ip)
                    / TCP(sport=22345, dport=80)
                    / Raw(b"v6-vrf")
                )
                rxs = self.send_and_expect(self.pg0, pkt * 4, dst_pg)
                for rx in rxs:
                    self.assert_packet_checksums_valid(rx)
                    self.assertEqual(rx[IPv6].src, "fd00:10::250")
                    self.assertEqual(rx[IPv6].dst, "fd00:10::11")
                    self.assertEqual(rx[TCP].dport, 8080)
                sport = rxs[0][TCP].sport

                rep = (
                    Ether(src=backend_mac, dst=dst_pg.local_mac)
                    / IPv6(src="fd00:10::11", dst="fd00:10::250")
                    / TCP(sport=8080, dport=sport)
                    / Raw(b"v6-reply")
                )
                ret_rxs = self.send_and_expect(dst_pg, rep * 4, self.pg0)
                for rx in ret_rxs:
                    self.assert_packet_checksums_valid(rx)
                    self.assertEqual(rx[IPv6].src, vip_ip)
                    self.assertEqual(rx[IPv6].dst, client_ip6)
                    self.assertEqual(rx[TCP].sport, 80)
                    self.assertEqual(rx[TCP].dport, 22345)
        finally:
            tr_a.remove_vpp_config()
            tr_b.remove_vpp_config()

    def test_vrf_overlapping_internal_vips_and_cleanup(self):
        """Identical internal VIP 10.0.0.200:80 in two VRFs + dump + zero client leak"""
        tr_a = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.200", port=80, fib_table=self.VRF_A),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()
        tr_b = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.200", port=80, fib_table=self.VRF_B),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=9090, fib_table=self.VRF_B),
                )
            ],
        ).add_vpp_config()

        self.assertNotEqual(tr_a.id, tr_b.id)
        dump_a = tr_a.query_vpp_config()
        dump_b = tr_b.query_vpp_config()
        self.assertIsNotNone(dump_a)
        self.assertIsNotNone(dump_b)
        self.assertEqual(dump_a.vip.fib_table, self.VRF_A)
        self.assertEqual(dump_b.vip.fib_table, self.VRF_B)
        self.assertEqual(dump_a.vip.port, 80)
        self.assertEqual(dump_a.paths[0].dst_ep.fib_table, self.VRF_A)
        self.assertEqual(dump_b.paths[0].dst_ep.fib_table, self.VRF_B)

        # Client 10.0.0.12 in VRF_A -> 10.0.0.200:80 hits port 8080 on pg1
        for pg, cli_mac, be_mac, exp_port in [
            (self.pg1, "02:01:00:00:00:12", "02:01:00:00:00:11", 8080),
            (self.pg2, "02:02:00:00:00:12", "02:02:00:00:00:11", 9090),
        ]:
            pkt = (
                Ether(src=cli_mac, dst=pg.local_mac)
                / IP(src="10.0.0.12", dst="10.0.0.200")
                / TCP(sport=33333, dport=80)
                / Raw(b"internal-vip")
            )
            rxs = self.send_and_expect(pg, pkt * 2, pg)
            self.assertEqual(rxs[0][Ether].dst, be_mac)
            self.assertEqual(rxs[0][IP].src, "10.0.0.250")
            self.assertEqual(rxs[0][IP].dst, "10.0.0.11")
            self.assertEqual(rxs[0][TCP].dport, exp_port)

            rep = (
                Ether(src=be_mac, dst=pg.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=exp_port, dport=rxs[0][TCP].sport)
                / Raw(b"internal-reply")
            )
            ret_rxs = self.send_and_expect(pg, rep * 2, pg)
            self.assertEqual(ret_rxs[0][Ether].dst, cli_mac)
            self.assertEqual(ret_rxs[0][IP].src, "10.0.0.200")
            self.assertEqual(ret_rxs[0][IP].dst, "10.0.0.12")
            self.assertEqual(ret_rxs[0][TCP].sport, 80)

        tr_a.remove_vpp_config()
        tr_b.remove_vpp_config()
        self.vapi.cnat_session_purge()
        clients_cli = self.vapi.cli("show cnat client")
        self.assertIn("0 clients", clients_cli)

    def test_cross_vrf_maglev_load_balancing(self):
        """Single Maglev VIP balancing simultaneously across identical 10.0.0.11:8080 in VRF_A and VRF_B"""
        maglev = VppEnum.vl_api_cnat_lb_type_t.CNAT_LB_TYPE_MAGLEV
        # Test both from VRF 0 (external VIP) AND from 3rd VRF_C (internal cross-VPC VIP)
        tr_ext = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.100", port=443, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                ),
            ],
            lb_type=maglev,
        ).add_vpp_config()

        tr_cross_vpc = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.200", port=443, fib_table=self.VRF_C),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                ),
            ],
            lb_type=maglev,
        ).add_vpp_config()

        try:
            for src_pg, src_mac, src_ip, vip_ip in [
                (
                    self.pg0,
                    self.pg0.remote_mac,
                    self.pg0.remote_hosts[0].ip4,
                    "30.0.0.100",
                ),
                (self.pg3, "02:03:00:00:00:15", "10.0.0.15", "10.0.0.200"),
            ]:
                pkts = [
                    Ether(src=src_mac, dst=src_pg.local_mac)
                    / IP(src=src_ip, dst=vip_ip)
                    / TCP(sport=20000 + i, dport=443)
                    / Raw(b"maglev")
                    for i in range(64)
                ]
                self.pg1.enable_capture()
                self.pg2.enable_capture()
                src_pg.add_stream(pkts)
                self.pg_start()

                cap_a = self.pg1._get_capture()
                cap_b = self.pg2._get_capture()
                rx_a = cap_a.res if cap_a else []
                rx_b = cap_b.res if cap_b else []
                self.assertEqual(len(rx_a) + len(rx_b), 64)
                # Maglev over 2 backends with distinct VRF table_ids must split roughly 50/50
                self.assertGreaterEqual(len(rx_a), 20)
                self.assertGreaterEqual(len(rx_b), 20)

                # Verify return packets from BOTH VRF_A and VRF_B route back to src_pg (VRF 0 or VRF_C!)
                for dst_pg, be_mac, sample in [
                    (self.pg1, "02:01:00:00:00:11", rx_a[0]),
                    (self.pg2, "02:02:00:00:00:11", rx_b[0]),
                ]:
                    rep = (
                        Ether(src=be_mac, dst=dst_pg.local_mac)
                        / IP(src="10.0.0.11", dst="10.0.0.250")
                        / TCP(sport=8080, dport=sample[TCP].sport)
                        / Raw(b"maglev-ack")
                    )
                    ret = self.send_and_expect(dst_pg, [rep], src_pg)
                    self.assertEqual(ret[0][IP].src, vip_ip)
                    self.assertEqual(ret[0][IP].dst, src_ip)
                    self.assertEqual(ret[0][TCP].sport, 443)
        finally:
            tr_ext.remove_vpp_config()
            tr_cross_vpc.remove_vpp_config()

    def test_vrf_hairpinning_and_self_hairpinning(self):
        """Sibling VM hairpin (10.0.0.12 -> Public VIP -> 10.0.0.11) and self-hairpin (10.0.0.11 -> VIP -> 10.0.0.11)"""
        # Route 30.0.0.50/32 from VRF_A into table 0 (simulating project egress lookup to public VIP)
        r_leak = VppIpRoute(
            self,
            "30.0.0.50",
            32,
            [VppRoutePath("0.0.0.0", INVALID_INDEX, nh_table_id=0)],
            table_id=self.VRF_A,
        ).add_vpp_config()

        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.50", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()

        try:
            for client_ip, client_mac, sport in [
                ("10.0.0.12", "02:01:00:00:00:12", 41001),  # sibling VM in same VNI
                ("10.0.0.11", "02:01:00:00:00:11", 41002),  # self-hairpinning!
            ]:
                pkt = (
                    Ether(src=client_mac, dst=self.pg1.local_mac)
                    / IP(src=client_ip, dst="30.0.0.50")
                    / TCP(sport=sport, dport=80)
                    / Raw(b"hairpin")
                )
                rxs = self.send_and_expect(self.pg1, [pkt], self.pg1)
                self.assertEqual(rxs[0][Ether].dst, "02:01:00:00:00:11")
                self.assertEqual(rxs[0][IP].src, "10.0.0.250")
                self.assertEqual(rxs[0][IP].dst, "10.0.0.11")
                self.assertEqual(rxs[0][TCP].dport, 8080)

                rep = (
                    Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.11", dst="10.0.0.250")
                    / TCP(sport=8080, dport=rxs[0][TCP].sport)
                    / Raw(b"hairpin-reply")
                )
                ret = self.send_and_expect(self.pg1, [rep], self.pg1)
                self.assertEqual(ret[0][Ether].dst, client_mac)
                self.assertEqual(ret[0][IP].src, "30.0.0.50")
                self.assertEqual(ret[0][IP].dst, client_ip)
                self.assertEqual(ret[0][TCP].sport, 80)
                self.assertEqual(ret[0][TCP].dport, sport)
        finally:
            tr.remove_vpp_config()
            r_leak.remove_vpp_config()

    def test_vrf_snat_port_collision_and_security_guards(self):
        """Lockless SNAT port collision resolution, BVI non-hijacking, and NO_SUCH_FIB guard"""
        # 1. Non-existent fib_table must return VNET_API_ERROR_NO_SUCH_FIB (-3) cleanly
        with self.assertRaises(UnexpectedApiReturnValueError) as cm:
            self.vapi.cnat_translation_update_v2(
                translation={
                    "vip": EndpointV2(
                        ip="30.0.0.99", port=80, fib_table=99999
                    ).encode(),
                    "ip_proto": VppEnum.vl_api_ip_proto_t.IP_API_PROTO_TCP,
                    "lb_type": 0,
                    "n_paths": 0,
                    "paths": [],
                    "flow_hash_config": 0,
                    "flags": 0,
                }
            )
        self.assertEqual(cm.exception.retval, -3)

        # 2. Two distinct clients sending from the EXACT same sport=44444 to the same VIP/backend
        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.77", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()

        # Enable cnat-input feature on pg2 (VRF_B) and route 30.0.0.77/32 from VRF_B -> table 0:
        # Project B sending to Project A's Public VIP 30.0.0.77 MUST go to Project A (pg1), NOT Project B's own 10.0.0.11!
        r_b_to_0 = VppIpRoute(
            self,
            "30.0.0.77",
            32,
            [VppRoutePath("0.0.0.0", INVALID_INDEX, nh_table_id=0)],
            table_id=self.VRF_B,
        ).add_vpp_config()
        self.vapi.feature_cnat_enable_disable(
            sw_if_index=self.pg2.sw_if_index, enable_disable=True
        )

        try:
            c0 = self.pg0.remote_hosts[0].ip4
            c1 = self.pg0.remote_hosts[1].ip4
            pkt0 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c0, dst="30.0.0.77")
                / TCP(sport=44444, dport=80)
            )
            pkt1 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c1, dst="30.0.0.77")
                / TCP(sport=44444, dport=80)
            )
            rx0 = self.send_and_expect(self.pg0, [pkt0], self.pg1)[0]
            rx1 = self.send_and_expect(self.pg0, [pkt1], self.pg1)[0]
            # First flow keeps 44444; second flow reallocates a distinct SNAT source port!
            self.assertEqual(rx0[TCP].sport, 44444)
            self.assertNotEqual(rx1[TCP].sport, 44444)

            for rx_be, exp_cli in [(rx0, c0), (rx1, c1)]:
                rep = (
                    Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.11", dst="10.0.0.250")
                    / TCP(sport=8080, dport=rx_be[TCP].sport)
                )
                ret = self.send_and_expect(self.pg1, [rep], self.pg0)[0]
                self.assertEqual(ret[IP].dst, exp_cli)
                self.assertEqual(ret[TCP].dport, 44444)

            # Project B (10.0.0.12 on pg2 with cnat-input enabled!) calling 30.0.0.77:80
            # must arrive on Project A's pg1 (10.0.0.11 in VRF_A), NOT hijacked into VRF_B!
            pkt_b = (
                Ether(src="02:02:00:00:00:12", dst=self.pg2.local_mac)
                / IP(src="10.0.0.12", dst="30.0.0.77")
                / TCP(sport=50001, dport=80)
            )
            rx_from_b = self.send_and_expect(self.pg2, [pkt_b], self.pg1)[0]
            self.assertEqual(rx_from_b[IP].src, "10.0.0.250")
            self.assertEqual(rx_from_b[IP].dst, "10.0.0.11")
            rep_to_b = (
                Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=8080, dport=rx_from_b[TCP].sport)
            )
            ret_b = self.send_and_expect(self.pg1, [rep_to_b], self.pg2)[0]
            self.assertEqual(ret_b[IP].src, "30.0.0.77")
            self.assertEqual(ret_b[IP].dst, "10.0.0.12")
        finally:
            self.vapi.feature_cnat_enable_disable(
                sw_if_index=self.pg2.sw_if_index, enable_disable=False
            )
            r_b_to_0.remove_vpp_config()
            tr.remove_vpp_config()

    def test_vrf_out_of_order_table_delete_safety(self):
        """Deleting an IP table while CNAT translation and sessions exist must not crash VPP"""
        temp_tid = 205
        tbl = VppIpTable(self, temp_tid, is_ip6=False).add_vpp_config()
        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.200", port=80, fib_table=temp_tid),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=temp_tid),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=temp_tid),
                )
            ],
        ).add_vpp_config()
        # Delete IP table BEFORE deleting CNAT translation (fib_table_lock must keep FIB alive!)
        tbl.remove_vpp_config()
        # Now delete CNAT translation: last fib_table_unlock destroys FIB cleanly with zero crash
        tr.remove_vpp_config()
        self.vapi.cnat_session_purge()

    def test_vrf_auto_fib_and_invalid_fib_rejection(self):
        """AUTO_FIB creates/unlocks tables cleanly and fib_table ~0 is rejected on VIP/dst_ep"""
        flags_enum = VppEnum.vl_api_cnat_translation_flags_t
        auto_fib_tid = 444

        def table_ids(is_ip6=0):
            return {
                t.table.table_id
                for t in self.vapi.ip_table_dump()
                if t.table.is_ip6 == is_ip6
            }

        self.assertNotIn(auto_fib_tid, table_ids())

        # Missing table without CNAT_TRANSLATION_AUTO_FIB must fail
        with self.assertRaises(UnexpectedApiReturnValueError):
            TranslationV2(
                self,
                TCP,
                EndpointV2(ip="30.0.0.10", port=80, fib_table=auto_fib_tid),
                [
                    (
                        EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                        EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    )
                ],
                flags=0,
            ).add_vpp_config()
        self.assertNotIn(auto_fib_tid, table_ids())

        # AUTO_FIB rollback when a subsequent endpoint fails: no leaked FIB table
        with self.assertRaises(UnexpectedApiReturnValueError):
            TranslationV2(
                self,
                TCP,
                EndpointV2(ip="30.0.0.10", port=80, fib_table=auto_fib_tid),
                [
                    (
                        EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                        EndpointV2(ip="10.0.0.11", port=8080, fib_table=0xFFFFFFFF),
                    )
                ],
                flags=flags_enum.CNAT_TRANSLATION_AUTO_FIB,
            ).add_vpp_config()
        self.assertNotIn(auto_fib_tid, table_ids())

        # fib_table == 0xFFFFFFFF must be rejected on VIP, dst_ep, and explicit src_ep
        for bad_vip, bad_src, bad_dst in [
            (
                EndpointV2(ip="30.0.0.10", port=80, fib_table=0xFFFFFFFF),
                EndpointV2(ip="0.0.0.0", port=0, fib_table=0xFFFFFFFF),
                EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
            ),
            (
                EndpointV2(ip="30.0.0.10", port=80, fib_table=0),
                EndpointV2(ip="0.0.0.0", port=0, fib_table=0xFFFFFFFF),
                EndpointV2(ip="10.0.0.11", port=8080, fib_table=0xFFFFFFFF),
            ),
            (
                EndpointV2(ip="30.0.0.10", port=80, fib_table=0),
                EndpointV2(ip="10.0.0.250", port=0, fib_table=0xFFFFFFFF),
                EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
            ),
        ]:
            with self.assertRaises(UnexpectedApiReturnValueError):
                TranslationV2(self, TCP, bad_vip, [(bad_src, bad_dst)]).add_vpp_config()

        # Omitted src_ep with fib_table == 0xFFFFFFFF is accepted
        tr_no_snat = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.11", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="0.0.0.0", port=0, fib_table=0xFFFFFFFF),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()
        tr_no_snat.remove_vpp_config()

        # Valid AUTO_FIB creates table and releases lock cleanly on delete
        tr_auto = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.12", port=80, fib_table=auto_fib_tid),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=auto_fib_tid + 1),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            flags=flags_enum.CNAT_TRANSLATION_AUTO_FIB,
        ).add_vpp_config()
        self.assertIn(auto_fib_tid, table_ids())
        self.assertIn(auto_fib_tid + 1, table_ids())
        tr_auto.remove_vpp_config()
        self.vapi.cnat_session_purge()
        self.assertNotIn(auto_fib_tid, table_ids())
        self.assertNotIn(auto_fib_tid + 1, table_ids())

    def test_vrf_sw_if_index_delete_cleanup(self):
        """Deleting multiple sw_if_index VIP interfaces does not collide in translation DB"""
        lo1 = VppLoInterface(self)
        lo2 = VppLoInterface(self)
        lo3 = VppLoInterface(self)
        lo4 = VppLoInterface(self)

        # Case A: two unresolved sw_if_index VIPs with identical proto/port
        tr1 = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=lo1.sw_if_index, port=8080, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()
        tr2 = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=lo2.sw_if_index, port=8080, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
        ).add_vpp_config()

        # Case B: two resolved sw_if_index VIPs with identical proto/port
        self.vapi.sw_interface_add_del_address(
            sw_if_index=lo3.sw_if_index, is_add=1, prefix="172.31.1.1/32"
        )
        self.vapi.sw_interface_add_del_address(
            sw_if_index=lo4.sw_if_index, is_add=1, prefix="172.31.2.1/32"
        )
        tr3 = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=lo3.sw_if_index, port=8080, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
        ).add_vpp_config()
        tr4 = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=lo4.sw_if_index, port=8080, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
        ).add_vpp_config()

        lo1.remove_vpp_config()
        lo2.remove_vpp_config()
        lo3.remove_vpp_config()
        lo4.remove_vpp_config()

        tr1.remove_vpp_config()
        tr2.remove_vpp_config()
        tr3.remove_vpp_config()
        tr4.remove_vpp_config()
        self.vapi.cnat_session_purge()
        self.assertEqual(len(self.vapi.cnat_translation_v2_dump()), 0)
        self.assertIn("0 clients", self.vapi.cli("show cnat client"))

    def test_vrf_alloc_port_free_across_vrfs(self):
        """CNAT_TRANSLATION_ALLOC_PORT frees ports into FIB 0 even when client is in VRF != 0"""
        flags_enum = VppEnum.vl_api_cnat_translation_flags_t
        r_leak = VppIpRoute(
            self,
            "30.0.0.60",
            32,
            [VppRoutePath("0.0.0.0", INVALID_INDEX, nh_table_id=0)],
            table_id=self.VRF_A,
        ).add_vpp_config()

        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.60", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
            flags=flags_enum.CNAT_TRANSLATION_ALLOC_PORT,
        ).add_vpp_config()

        try:
            # Verify privileged port < 1024 is mapped into [1024..65535] and >= 1024 releases cleanly
            p1 = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="30.0.0.60")
                / TCP(sport=500, dport=80, flags="S")
                / Raw(b"alloc-1")
            )
            rxs1 = self.send_and_expect(self.pg1, [p1], self.pg2)
            sport1 = rxs1[0][TCP].sport
            self.assertGreaterEqual(sport1, 1024)

            rep1 = (
                Ether(src="02:02:00:00:00:11", dst=self.pg2.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=8080, dport=sport1, flags="SA")
                / Raw(b"ack-1")
            )
            ret1 = self.send_and_expect(self.pg2, [rep1], self.pg1)
            self.assertEqual(ret1[0][IP].src, "30.0.0.60")
            self.assertEqual(ret1[0][TCP].dport, 500)

            self.vapi.cnat_session_purge()

            p2 = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="30.0.0.60")
                / TCP(sport=31002, dport=80, flags="S")
                / Raw(b"alloc-2")
            )
            rxs2 = self.send_and_expect(self.pg1, [p2], self.pg2)
            self.assertEqual(rxs2[0][TCP].sport, 31002)
            self.vapi.cnat_session_purge()

            # Configure an independent SNAT allocator in VRF_A and ensure expiring a VIP
            # session initiated from VRF_A never corrupts VRF_A's SNAT bitmap
            vrf_a_fib = None
            for line in self.vapi.cli("show ip fib table 101").splitlines():
                if "fib_index:" in line and "ipv4-VRF:101" in line:
                    vrf_a_fib = int(line.split("fib_index:")[1].split(",")[0].strip())
                    break
            self.assertIsNotNone(vrf_a_fib)

            snat_configured = False
            try:
                self.vapi.cnat_set_snat_addresses_v2(
                    fwd_fib_index=vrf_a_fib,
                    ret_fib_index=vrf_a_fib,
                    snat_ip4="10.0.0.249",
                    sw_if_index=INVALID_INDEX,
                    flags=0,
                )
                snat_configured = True
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=self.pg1.sw_if_index, enable_disable=1
                )
                # 1. Start an output SNAT session in VRF_A (allocates 0xC000 from VRF_A's allocator)
                snat_syn = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="10.0.0.11")
                    / TCP(sport=41010, dport=9000, flags="S")
                )
                snat_rx = self.send_and_expect(self.pg1, [snat_syn], self.pg1)
                vrf_a_port = snat_rx[0][TCP].sport
                self.assertEqual(vrf_a_port, 0xC000)

                # Promote SNAT TCP session to tcp-max-age via SYN-ACK
                snat_sa = (
                    Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.11", dst="10.0.0.249")
                    / TCP(sport=9000, dport=vrf_a_port, flags="SA")
                )
                self.send_and_expect(self.pg1, [snat_sa], self.pg1)

                # 2. Start a VIP ALLOC_PORT session from VRF_A
                vip_syn = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="30.0.0.60")
                    / TCP(sport=41011, dport=80, flags="S")
                )
                vip_rx = self.send_and_expect(self.pg1, [vip_syn], self.pg2)
                self.assertGreaterEqual(vip_rx[0][TCP].sport, 1024)

                # Mark VIP session with TCP FIN so scanner expires ONLY the VIP session
                vip_fin = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="30.0.0.60")
                    / TCP(sport=41011, dport=80, flags="F")
                )
                self.send_and_expect(self.pg1, [vip_fin], self.pg2)

                self.vapi.cli("test cnat scanner on")
                self.virtual_sleep(4)
                snat_ack = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="10.0.0.11")
                    / TCP(sport=41010, dport=9000, flags="A")
                )
                self.send_and_expect(self.pg1, [snat_ack], self.pg1)
                self.virtual_sleep(3)
                self.vapi.cli("test cnat scanner off")

                # A new VRF_A SNAT flow must NOT reuse 0xC000 (that bit belongs to live snat_syn!)
                snat_syn2 = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="10.0.0.11")
                    / TCP(sport=41012, dport=9001, flags="S")
                )
                snat_rx2 = self.send_and_expect(self.pg1, [snat_syn2], self.pg1)
                self.assertEqual(snat_rx2[0][TCP].sport, 0xC001)

                # Meanwhile a new VIP ALLOC_PORT flow cleanly reuses 41011!
                vip_syn2 = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="30.0.0.60")
                    / TCP(sport=41011, dport=80, flags="S")
                )
                vip_rx2 = self.send_and_expect(self.pg1, [vip_syn2], self.pg2)
                self.assertEqual(vip_rx2[0][TCP].sport, 41011)
            finally:
                self.vapi.cli("test cnat scanner off")
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=self.pg1.sw_if_index, enable_disable=0
                )
                self.vapi.cnat_session_purge()
                if snat_configured:
                    self.vapi.cnat_set_snat_addresses_v2(
                        fwd_fib_index=vrf_a_fib,
                        ret_fib_index=vrf_a_fib,
                        snat_ip4="0.0.0.0",
                        sw_if_index=INVALID_INDEX,
                        flags=0,
                    )
        finally:
            self.vapi.cnat_session_purge()
            tr.remove_vpp_config()
            r_leak.remove_vpp_config()

    def test_v1_flow_hash_config_mapping(self):
        """v1 cnat_translation_update decodes flow_hash_config flags cleanly"""
        # Use SRC_PORT-only (0x04) vs DST_PORT-only (0x08) via legacy v1 API
        tr_sport = Translation(
            self,
            TCP,
            Endpoint(ip="30.0.0.71", port=80, is_v6=False),
            [
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg0, pgi=1, port=4001, is_v6=False),
                ),
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg0, pgi=2, port=4002, is_v6=False),
                ),
            ],
            0x04,  # IP_API_V2_FLOW_HASH_SRC_PORT
        ).add_vpp_config()
        tr_dport = Translation(
            self,
            TCP,
            Endpoint(ip="30.0.0.72", port=80, is_v6=False),
            [
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg0, pgi=1, port=4011, is_v6=False),
                ),
                (
                    Endpoint(is_v6=False),
                    Endpoint(pg=self.pg0, pgi=2, port=4012, is_v6=False),
                ),
            ],
            0x08,  # IP_API_V2_FLOW_HASH_DST_PORT
        ).add_vpp_config()

        try:
            dumps = {
                d.translation.id: d.translation
                for d in self.vapi.cnat_translation_v2_dump()
            }
            self.assertEqual(dumps[tr_sport.id].flow_hash_config, 0x04)
            self.assertEqual(dumps[tr_dport.id].flow_hash_config, 0x08)

            # With SRC_PORT-only hashing, varying sport spreads traffic across both backends
            seen_sport_hash = set()
            for sp in range(5000, 5032):
                p = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.71")
                    / TCP(sport=sp, dport=80)
                )
                rxs = self.send_and_expect(self.pg0, [p], self.pg0)
                seen_sport_hash.add(rxs[0][TCP].dport)
            self.assertEqual(seen_sport_hash, {4001, 4002})

            # With DST_PORT-only hashing, varying sport always hits the same backend
            seen_dport_hash = set()
            for sp in range(5000, 5016):
                p = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=self.pg0.remote_hosts[0].ip4, dst="30.0.0.72")
                    / TCP(sport=sp, dport=80)
                )
                rxs = self.send_and_expect(self.pg0, [p], self.pg0)
                seen_dport_hash.add(rxs[0][TCP].dport)
            self.assertEqual(len(seen_dport_hash), 1)
        finally:
            self.vapi.cnat_session_purge()
            tr_sport.remove_vpp_config()
            tr_dport.remove_vpp_config()

    def test_sw_if_index_table_bind_update(self):
        """Moving a sw_if_index endpoint's interface updates ce_fib_idx and locks"""
        temp_tid = 206
        tbl_temp = VppIpTable(
            self, temp_tid, is_ip6=False, register=False
        ).add_vpp_config()
        lo_vip = VppLoInterface(self)
        lo_dst = VppLoInterface(self)
        lo_vip.set_table_ip4(temp_tid)
        lo_dst.set_table_ip4(temp_tid)

        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=lo_vip.sw_if_index, port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(sw_if_index=lo_dst.sw_if_index, port=8080, fib_table=0),
                )
            ],
        ).add_vpp_config()

        # Rebind pg3 from VRF_C -> VRF_A as a live traffic backend interface
        for host_id in (11, 12, 15):
            self.vapi.ip_neighbor_add_del(
                sw_if_index=self.pg3.sw_if_index,
                mac_address=f"02:03:00:00:00:{host_id:02d}",
                ip_address=f"10.0.0.{host_id}",
                is_add=0,
            )
        self.vapi.sw_interface_add_del_address(
            sw_if_index=self.pg3.sw_if_index, is_add=0, prefix="10.0.0.1/24"
        )
        tr_live = TranslationV2(
            self,
            TCP,
            EndpointV2(sw_if_index=self.pg3.sw_if_index, port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
        ).add_vpp_config()

        try:
            dump = tr.query_vpp_config()
            self.assertEqual(dump.vip.fib_table, temp_tid)
            self.assertEqual(dump.paths[0].dst_ep.fib_table, temp_tid)

            # Move loopback endpoints out of temp_tid -> VRF_A / VRF_B and delete temp_tid
            lo_vip.set_table_ip4(self.VRF_A)
            lo_dst.set_table_ip4(self.VRF_B)

            dump = tr.query_vpp_config()
            self.assertEqual(dump.vip.fib_table, self.VRF_A)
            self.assertEqual(dump.paths[0].dst_ep.fib_table, self.VRF_B)

            # temp_tid must have no remaining CNAT FIB lock
            tbl_temp.remove_vpp_config()
            remaining_v4 = {
                t.table.table_id
                for t in self.vapi.ip_table_dump()
                if not t.table.is_ip6
            }
            self.assertNotIn(temp_tid, remaining_v4)

            # Verify live VIP translation tracks pg3 move VRF_C -> VRF_A cleanly
            self.assertEqual(tr_live.query_vpp_config().vip.fib_table, self.VRF_C)
            self.pg3.set_table_ip4(self.VRF_A)
            self.assertEqual(tr_live.query_vpp_config().vip.fib_table, self.VRF_A)

            self.vapi.sw_interface_add_del_address(
                sw_if_index=self.pg3.sw_if_index, is_add=1, prefix="10.99.0.1/24"
            )
            pkt = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="10.99.0.1")
                / TCP(sport=44444, dport=80)
                / Raw(b"rebound-vrf")
            )
            rxs = self.send_and_expect(self.pg1, [pkt], self.pg2)
            self.assertEqual(rxs[0][IP].src, "10.0.0.250")
            self.assertEqual(rxs[0][IP].dst, "10.0.0.11")
            self.assertEqual(rxs[0][TCP].dport, 8080)
        finally:
            self.vapi.cnat_session_purge()
            tr_live.remove_vpp_config()
            tr.remove_vpp_config()
            lo_vip.remove_vpp_config()
            lo_dst.remove_vpp_config()

            # Restore pg3 back into VRF_C with original addressing for tearDown
            self.vapi.sw_interface_add_del_address(
                sw_if_index=self.pg3.sw_if_index, is_add=0, prefix="10.99.0.1/24"
            )
            self.pg3.set_table_ip4(self.VRF_C)
            self.vapi.sw_interface_add_del_address(
                sw_if_index=self.pg3.sw_if_index, is_add=1, prefix="10.0.0.1/24"
            )
            for host_id in (11, 12, 15):
                self.vapi.ip_neighbor_add_del(
                    sw_if_index=self.pg3.sw_if_index,
                    mac_address=f"02:03:00:00:00:{host_id:02d}",
                    ip_address=f"10.0.0.{host_id}",
                    is_add=1,
                )

    def test_input_feature_cross_vrf_drop_counter(self):
        """cnat-input increments cross-VRF error counter unless NO_RETURN_SESSION is set"""
        flags_enum = VppEnum.vl_api_cnat_translation_flags_t
        self.vapi.feature_cnat_enable_disable(
            sw_if_index=self.pg1.sw_if_index, enable_disable=1
        )

        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.220", port=80, fib_table=self.VRF_A),
            [
                (
                    EndpointV2(ip="0.0.0.0", port=0, fib_table=0xFFFFFFFF),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
            flags=flags_enum.CNAT_TRANSLATION_NO_CLIENT,
        ).add_vpp_config()
        tr_noreturn = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="10.0.0.221", port=80, fib_table=self.VRF_A),
            [
                (
                    EndpointV2(ip="0.0.0.0", port=0, fib_table=0xFFFFFFFF),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                )
            ],
            flags=(
                flags_enum.CNAT_TRANSLATION_NO_CLIENT
                | flags_enum.CNAT_TRANSLATION_NO_RETURN_SESSION
            ),
        ).add_vpp_config()
        try:
            err_path = "/err/cnat-input-ip4/cross-VRF feature backend requires no-return-session"
            before = self.statistics.get_err_counter(err_path)

            pkt = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="10.0.0.220")
                / TCP(sport=45001, dport=80)
            )
            self.send_and_assert_no_replies(self.pg1, pkt * 3)
            after = self.statistics.get_err_counter(err_path)
            self.assertEqual(after - before, 3)

            # With NO_RETURN_SESSION, cross-VRF feature translation forwards one-way into VRF_B
            pkt_ok = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="10.0.0.221")
                / TCP(sport=45002, dport=80)
            )
            rxs = self.send_and_expect(self.pg1, [pkt_ok], self.pg2)
            self.assertEqual(rxs[0][IP].src, "10.0.0.12")
            self.assertEqual(rxs[0][IP].dst, "10.0.0.11")
            self.assertEqual(rxs[0][TCP].dport, 8080)
        finally:
            self.vapi.cnat_session_purge()
            tr.remove_vpp_config()
            tr_noreturn.remove_vpp_config()
            self.vapi.feature_cnat_enable_disable(
                sw_if_index=self.pg1.sw_if_index, enable_disable=0
            )

    def test_vrf_iteration2_neon_adversarial_regressions(self):
        """Iteration-2 adversarial checks: N1 ICMP DoS, N2 IPv6 PTB csum, N5 high-weight Maglev, N6 AutoFIB destroy, N7c, N9, N11b"""
        maglev = VppEnum.vl_api_cnat_lb_type_t.CNAT_LB_TYPE_MAGLEV
        auto_fib_flag = 128

        # --- N6: CNAT_TRANSLATION_AUTO_FIB creates VRF 777 without ip_table_add_del AND auto-destroys on del ---
        tr_auto = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.77.0.1", port=80, fib_table=777),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            flags=auto_fib_flag,
        ).add_vpp_config()
        tids_during = {
            t.table.table_id for t in self.vapi.ip_table_dump() if not t.table.is_ip6
        }
        self.assertIn(777, tids_during)
        tr_auto.remove_vpp_config()
        tids_after = {
            t.table.table_id for t in self.vapi.ip_table_dump() if not t.table.is_ip6
        }
        self.assertNotIn(777, tids_after)

        # --- N1 (Forged outer ICMPv4 & ICMPv6 error -> 0 sessions) & N2 (IPv6 Packet Too Big Type 2 + folded TCP csum) ---
        tr_v4 = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.88", port=80, fib_table=0),
            [
                (
                    EndpointV2(
                        sw_if_index=self.pg1.sw_if_index, port=0, fib_table=self.VRF_A
                    ),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            lb_type=maglev,
            fhc=0x05,  # N9: IP_API_V2_FLOW_HASH_SRC_IP (1) | IP_API_V2_FLOW_HASH_SRC_PORT (4)
            flags=1,
        ).add_vpp_config()

        tr_v6 = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="2001:db8::88", port=80, fib_table=0, is_v6=True),
            [
                (
                    EndpointV2(
                        ip="fd00:10::250", port=0, fib_table=self.VRF_A, is_v6=True
                    ),
                    EndpointV2(
                        ip="fd00:10::11", port=8080, fib_table=self.VRF_A, is_v6=True
                    ),
                )
            ],
            lb_type=maglev,
            flags=1,
        ).add_vpp_config()

        try:
            # N9 round-trip check
            dumped = tr_v4.query_vpp_config()
            self.assertEqual(int(dumped.flow_hash_config), 0x05)
            self.assertEqual(str(dumped.paths[0].src_ep.addr), "10.0.0.1")

            # N11b: Adding and deleting an unrelated secondary IP on pg1 must NOT zero out resolved 10.0.0.1!
            self.vapi.sw_interface_add_del_address(
                sw_if_index=self.pg1.sw_if_index, is_add=1, prefix="10.0.99.1/24"
            )
            self.vapi.sw_interface_add_del_address(
                sw_if_index=self.pg1.sw_if_index, is_add=0, prefix="10.0.99.1/24"
            )
            self.assertEqual(
                str(tr_v4.query_vpp_config().paths[0].src_ep.addr), "10.0.0.1"
            )

            # N1: Unmatched forged ICMPv4 Dest Unreach & ICMPv6 Packet Too Big quoting VIP:80 must allocate ZERO sessions!
            self.vapi.cnat_session_purge()
            c4 = self.pg0.remote_hosts[0].ip4
            c6 = self.pg0.remote_hosts[0].ip6
            forged_v4 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src="198.51.100.99", dst="30.0.0.88")
                / ICMP(type=3, code=4, nexthopmtu=1400)
                / IP(src="30.0.0.88", dst=c4)
                / TCP(sport=80, dport=54321)
            )
            forged_v6 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IPv6(src="2001:db8:dead::1", dst="2001:db8::88")
                / ICMPv6PacketTooBig(mtu=1400)
                / IPv6(src="2001:db8::88", dst=c6)
                / TCP(sport=80, dport=54321)
            )
            self.send_and_assert_no_replies(self.pg0, [forged_v4, forged_v6])
            self.assertFalse(self.vapi.cnat_session_dump())

            # N7c: Enable feature_cnat on egress pg1 and verify forward VIP packet is NOT double-translated
            self.vapi.feature_cnat_enable_disable(
                sw_if_index=self.pg1.sw_if_index, enable_disable=True
            )
            try:
                syn4 = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c4, dst="30.0.0.88")
                    / TCP(sport=51111, dport=80)
                    / Raw(b"n7c-check")
                )
                rx4 = self.send_and_expect(self.pg0, [syn4], self.pg1)[0]
                self.assert_packet_checksums_valid(rx4)
                self.assertEqual(rx4[IP].src, "10.0.0.1")
                self.assertEqual(rx4[IP].dst, "10.0.0.11")
                self.assertEqual(rx4[TCP].dport, 8080)
            finally:
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=self.pg1.sw_if_index, enable_disable=False
                )

            # N2a + N2b: Real IPv6 flow followed by ICMPv6 Packet Too Big (Type 2) -> valid inner TCP & outer ICMPv6 checksums!
            syn6 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IPv6(src=c6, dst="2001:db8::88")
                / TCP(sport=52222, dport=80)
                / Raw(b"pmtud-payload")
            )
            rx6 = self.send_and_expect(self.pg0, [syn6], self.pg1)[0]
            self.assert_packet_checksums_valid(rx6)

            ptb6 = (
                Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                / IPv6(src="fd00:10::11", dst="fd00:10::250")
                / ICMPv6PacketTooBig(mtu=1450)
                / rx6[IPv6]
            )
            ptb_ret = self.send_and_expect(self.pg1, [ptb6], self.pg0)[0]
            self.assert_packet_checksums_valid(ptb_ret)
            self.assertEqual(ptb_ret[IPv6].dst, c6)
            self.assertEqual(ptb_ret[ICMPv6PacketTooBig].mtu, 1450)
            self.assertEqual(ptb_ret[IPerror6].src, c6)
            self.assertEqual(ptb_ret[IPerror6].dst, "2001:db8::88")

            # Also verify inner TCP checksum inside IPerror6 explicitly!
            rebuilt_inner = IPv6(bytes(ptb_ret[IPerror6]))
            self.assert_packet_checksums_valid(Ether() / rebuilt_inner)

            # N5: Smooth Deficit Weighted Maglev with 12 backends x weight=100 -> 0 starved backends!
            tr_w = TranslationV2(
                self,
                TCP,
                EndpointV2(ip="30.0.0.89", port=80, fib_table=0),
                [
                    (
                        EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                        EndpointV2(
                            ip="10.0.0.11", port=8100 + idx, fib_table=self.VRF_A
                        ),
                        0,
                        100,
                    )
                    for idx in range(12)
                ],
                lb_type=maglev,
                flags=1,
            ).add_vpp_config()
            try:
                pkts_w = [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c4, dst="30.0.0.89")
                    / TCP(sport=31000 + i, dport=80)
                    for i in range(144)
                ]
                rxs_w = self.send_and_expect(self.pg0, pkts_w, self.pg1)
                seen_ports = {p[TCP].dport for p in rxs_w}
                # Previously backends #10/#11 (8110, 8111) got 0% on small M; now all 12 ports must be hit!
                self.assertEqual(seen_ports, {8100 + idx for idx in range(12)})
            finally:
                tr_w.remove_vpp_config()
        finally:
            tr_v4.remove_vpp_config()
            tr_v6.remove_vpp_config()
            self.vapi.cnat_session_purge()

    def test_weighted_maglev_and_drain_and_fixed_port(self):
        """Unequal-weight Maglev (1:3), live session survival during DRAIN, fixed src_ep port collision, NO_NAT, and ts_rw_bm rollback"""
        maglev = VppEnum.vl_api_cnat_lb_type_t.CNAT_LB_TYPE_MAGLEV
        flags_enum = VppEnum.vl_api_cnat_translation_flags_t
        ept_flags = VppEnum.vl_api_cnat_endpoint_tuple_flags_t
        c0 = self.pg0.remote_hosts[0].ip4
        c1 = self.pg0.remote_hosts[1].ip4

        # 1. Unequal coprime weights 1 and 3 must produce ~1:3 Maglev distribution
        tr_wm = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.91", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8081, fib_table=self.VRF_A),
                    0,
                    1,
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8082, fib_table=self.VRF_A),
                    0,
                    3,
                ),
            ],
            lb_type=maglev,
        ).add_vpp_config()
        try:
            dump = tr_wm.query_vpp_config()
            self.assertEqual(dump.paths[0].weight, 1)
            self.assertEqual(dump.paths[1].weight, 3)

            pkts = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c0, dst="30.0.0.91")
                / TCP(sport=20000 + i, dport=80)
                for i in range(200)
            ]
            rxs = self.send_and_expect(self.pg0, pkts, self.pg1)
            c_w1 = sum(1 for p in rxs if p[TCP].dport == 8081)
            c_w3 = sum(1 for p in rxs if p[TCP].dport == 8082)
            self.assertEqual(c_w1 + c_w3, 200)
            self.assertGreaterEqual(c_w1, 25)
            self.assertLessEqual(c_w1, 75)
            self.assertGreater(c_w3, 2 * c_w1)
        finally:
            self.vapi.cnat_session_purge()
            tr_wm.remove_vpp_config()

        # 2. Live established TCP session survives CNAT_EPT_DRAIN while new flows avoid drained backend
        tr_drain = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.92", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    0,
                    1,
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.12", port=8081, fib_table=self.VRF_A),
                    0,
                    1,
                ),
            ],
            lb_type=maglev,
        ).add_vpp_config()
        try:
            # Find a sport that lands on backend 0 (10.0.0.11:8080)
            live_sport = None
            live_snat_sport = None
            for sp in range(21000, 21040):
                syn = (
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c0, dst="30.0.0.92")
                    / TCP(sport=sp, dport=80, flags="S")
                )
                rx = self.send_and_expect(self.pg0, [syn], self.pg1)[0]
                if rx[TCP].dport == 8080:
                    live_sport = sp
                    live_snat_sport = rx[TCP].sport
                    sa = (
                        Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                        / IP(src="10.0.0.11", dst="10.0.0.250")
                        / TCP(sport=8080, dport=live_snat_sport, flags="SA")
                    )
                    ret = self.send_and_expect(self.pg1, [sa], self.pg0)[0]
                    self.assertEqual(ret[IP].src, "30.0.0.92")
                    self.assertEqual(ret[TCP].dport, sp)
                    break
            self.assertIsNotNone(live_sport)

            # Put backend 0 (10.0.0.11:8080) into CNAT_EPT_DRAIN
            tr_drain.paths = [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    ept_flags.CNAT_EPT_DRAIN,
                    1,
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.12", port=8081, fib_table=self.VRF_A),
                    0,
                    1,
                ),
            ]
            tr_drain.add_vpp_config()
            self.assertTrue(
                tr_drain.query_vpp_config().paths[0].flags & ept_flags.CNAT_EPT_DRAIN
            )

            # Existing established session continues to reach drained backend 0 bidirectionally
            ack = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c0, dst="30.0.0.92")
                / TCP(sport=live_sport, dport=80, flags="A")
                / Raw(b"keep-flowing")
            )
            rx_cont = self.send_and_expect(self.pg0, [ack], self.pg1)[0]
            self.assertEqual(rx_cont[IP].dst, "10.0.0.11")
            self.assertEqual(rx_cont[TCP].dport, 8080)

            rep_cont = (
                Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=8080, dport=live_snat_sport, flags="PA")
                / Raw(b"still-alive")
            )
            ret_cont = self.send_and_expect(self.pg1, [rep_cont], self.pg0)[0]
            self.assertEqual(ret_cont[IP].dst, c0)
            self.assertEqual(ret_cont[TCP].dport, live_sport)

            # All new flows must go strictly to active backend 1 (10.0.0.12:8081)
            new_pkts = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c1, dst="30.0.0.92")
                / TCP(sport=22000 + i, dport=80, flags="S")
                for i in range(32)
            ]
            new_rxs = self.send_and_expect(self.pg0, new_pkts, self.pg1)
            for p in new_rxs:
                self.assertEqual(p[IP].dst, "10.0.0.12")
                self.assertEqual(p[TCP].dport, 8081)
        finally:
            self.vapi.cnat_session_purge()
            tr_drain.remove_vpp_config()

        # 3. Fixed non-zero src_ep port WITHOUT ALLOCATE_PORT: 2nd colliding client drops
        #    with EXHAUSTED_PORTS instead of overwriting 1st client's live return session
        tr_fixed = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.93", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=5000, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            flags=0,
        ).add_vpp_config()
        try:
            p_cli1 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c0, dst="30.0.0.93")
                / TCP(sport=11111, dport=80, flags="S")
                / Raw(b"fixed-cli1")
            )
            rx_cli1 = self.send_and_expect(self.pg0, [p_cli1], self.pg1)[0]
            self.assertEqual(rx_cli1[IP].src, "10.0.0.250")
            self.assertEqual(rx_cli1[TCP].sport, 5000)

            err_path = "/err/ip4-cnat-tx/no more free ports"
            before_exhaust = self.statistics.get_err_counter(err_path)

            p_cli2 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c1, dst="30.0.0.93")
                / TCP(sport=11112, dport=80, flags="S")
                / Raw(b"fixed-cli2")
            )
            self.send_and_assert_no_replies(self.pg0, [p_cli2])
            after_exhaust = self.statistics.get_err_counter(err_path)
            self.assertEqual(after_exhaust - before_exhaust, 1)

            # Client 1's return path must still reach c0:11111 intact
            rep_cli1 = (
                Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=8080, dport=5000, flags="SA")
                / Raw(b"fixed-reply1")
            )
            ret_cli1 = self.send_and_expect(self.pg1, [rep_cli1], self.pg0)[0]
            self.assertEqual(ret_cli1[IP].src, "30.0.0.93")
            self.assertEqual(ret_cli1[IP].dst, c0)
            self.assertEqual(ret_cli1[TCP].sport, 80)
            self.assertEqual(ret_cli1[TCP].dport, 11111)
        finally:
            self.vapi.cnat_session_purge()
            tr_fixed.remove_vpp_config()

        # 4. Fixed non-zero src_ep port WITH ALLOCATE_PORT uses 5000 as hint and probes on collision
        tr_fixed_alloc = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.94", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=5000, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            flags=flags_enum.CNAT_TRANSLATION_ALLOC_PORT,
        ).add_vpp_config()
        try:
            rx_a = self.send_and_expect(
                self.pg0,
                [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c0, dst="30.0.0.94")
                    / TCP(sport=11113, dport=80)
                ],
                self.pg1,
            )[0]
            rx_b = self.send_and_expect(
                self.pg0,
                [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c1, dst="30.0.0.94")
                    / TCP(sport=11114, dport=80)
                ],
                self.pg1,
            )[0]
            self.assertEqual(rx_a[TCP].sport, 5000)
            self.assertNotEqual(rx_b[TCP].sport, 5000)
            self.assertGreaterEqual(rx_b[TCP].sport, 1024)
        finally:
            self.vapi.cnat_session_purge()
            tr_fixed_alloc.remove_vpp_config()

        # 5. CLI rejects weight > 255
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(
                "cnat translation add proto tcp vip 30.0.0.95 80 to ->10.0.0.11 8080 weight 256"
            )
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(
                "cnat translation add proto tcp vip 30.0.0.95 80 to ->10.0.0.11 8080 weight 300"
            )

        # 6. Pre-allocated ts (ts_rw_bm == 0) rollback in cnat-vip does not wedge retries in DROP
        r_leak = VppIpRoute(
            self,
            "30.0.0.96",
            32,
            [VppRoutePath("0.0.0.0", INVALID_INDEX, nh_table_id=0)],
            table_id=self.VRF_A,
        ).add_vpp_config()
        tr_retry = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.96", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=5100, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                )
            ],
            flags=0,
        ).add_vpp_config()
        self.vapi.feature_cnat_enable_disable(
            sw_if_index=self.pg1.sw_if_index, enable_disable=1
        )
        try:
            # Flow 1 claims port 5100 and lowers lifetime via FIN (expires in ~5s)
            f1 = (
                Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                / IP(src="10.0.0.12", dst="30.0.0.96")
                / TCP(sport=12000, dport=80, flags="F")
            )
            rx_f1 = self.send_and_expect(self.pg1, [f1], self.pg1)[0]
            self.assertEqual(rx_f1[TCP].sport, 5100)

            self.vapi.cli("test cnat scanner on")
            self.virtual_sleep(2)

            # Flow 2 pre-allocates empty ts in cnat-lookup (ts_rw_bm == 0) and hits port 5100 collision -> DROP
            f2 = (
                Ether(src="02:01:00:00:00:15", dst=self.pg1.local_mac)
                / IP(src="10.0.0.15", dst="30.0.0.96")
                / TCP(sport=12001, dport=80, flags="S")
            )
            self.send_and_assert_no_replies(self.pg1, [f2])

            # After Flow 1 expires (t=6s > 5s), Flow 2's pre-allocated ts is still alive and
            # retransmit must now succeed cleanly instead of getting stuck in DROP
            self.virtual_sleep(4)
            rx_f2 = self.send_and_expect(self.pg1, [f2], self.pg1)[0]
            self.assertEqual(rx_f2[IP].src, "10.0.0.250")
            self.assertEqual(rx_f2[TCP].sport, 5100)
        finally:
            self.vapi.cli("test cnat scanner off")
            self.vapi.feature_cnat_enable_disable(
                sw_if_index=self.pg1.sw_if_index, enable_disable=0
            )
            self.vapi.cnat_session_purge()
            tr_retry.remove_vpp_config()
            r_leak.remove_vpp_config()
            self.assertIn("0 clients", self.vapi.cli("show cnat client"))

        # 7. CNAT_EPT_NO_NAT skips SNAT even when src_ep has a non-zero address
        tr_nonat = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.97", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    ept_flags.CNAT_EPT_NO_NAT,
                    1,
                )
            ],
            flags=flags_enum.CNAT_TRANSLATION_NO_RETURN_SESSION,
        ).add_vpp_config()
        try:
            pkt_nonat = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c0, dst="30.0.0.97")
                / TCP(sport=12555, dport=80)
            )
            rx_nonat = self.send_and_expect(self.pg0, [pkt_nonat], self.pg1)[0]
            self.assertEqual(rx_nonat[IP].src, c0)
            self.assertEqual(rx_nonat[IP].dst, "10.0.0.11")
        finally:
            self.vapi.cnat_session_purge()
            tr_nonat.remove_vpp_config()

    def test_v6_metrics_and_api_flags(self):
        """Bidirectional VIP & per-backend L3 byte/session counters, legacy NONE mode, created/freed zero-drift, and cnat-return guard"""
        maglev = VppEnum.vl_api_cnat_lb_type_t.CNAT_LB_TYPE_MAGLEV
        ept_active = VppEnum.vl_api_cnat_endpoint_tuple_flags_t.CNAT_EPT_ACTIVE
        ept_drain = VppEnum.vl_api_cnat_endpoint_tuple_flags_t.CNAT_EPT_DRAIN

        def sum_combined(stat_path, idx):
            st = self.statistics.get_counter(stat_path)
            return (
                sum(w[idx]["packets"] for w in st),
                sum(w[idx]["bytes"] for w in st),
            )

        def sum_simple(stat_path, idx):
            st = self.statistics.get_counter(stat_path)
            return sum(w[idx] for w in st)

        # 1. Default metrics mode must be NONE (0, opt-in) on startup and preserve
        #    legacy first-packet-per-new-flow /net/cnat-translation accounting
        cfg0 = self.vapi.cnat_get_metrics_config()
        self.assertEqual(cfg0.flags, 0)

        c4 = self.pg0.remote_hosts[0].ip4
        fwd_payload = b"X" * 60  # 20 IP + 20 TCP + 60 = 100 L3 bytes
        ret_payload = b"Y" * 160  # 20 IP + 20 TCP + 160 = 200 L3 bytes

        tr_legacy = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.94", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    0,
                    1,
                )
            ],
            lb_type=maglev,
            flags=1,
        ).add_vpp_config()
        try:
            legacy_trk = tr_legacy.query_vpp_config().paths[0].trk_index
            pkts_leg = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c4, dst="30.0.0.94")
                / TCP(sport=52900, dport=80, flags="S" if n == 0 else "A")
                / Raw(fwd_payload)
                for n in range(5)
            ]
            rxs_leg = self.send_and_expect(self.pg0, pkts_leg, self.pg1)
            rep_leg = (
                Ether(src="02:01:00:00:00:11", dst=self.pg1.local_mac)
                / IP(src="10.0.0.11", dst="10.0.0.250")
                / TCP(sport=8080, dport=rxs_leg[0][TCP].sport, flags="SA")
                / Raw(ret_payload)
            )
            self.send_and_expect(self.pg1, [rep_leg], self.pg0)

            self.assertEqual(
                sum_combined("/net/cnat-translation", tr_legacy.id), (1, 100)
            )
            self.assertEqual(
                sum_combined("/net/cnat-translation-tx", tr_legacy.id), (0, 0)
            )
            self.assertEqual(
                sum_simple("/net/cnat-translation-sessions-created", tr_legacy.id), 0
            )
            self.assertEqual(sum_combined("/net/cnat-backend-rx", legacy_trk), (0, 0))
            self.assertEqual(sum_combined("/net/cnat-backend-tx", legacy_trk), (0, 0))
            self.assertEqual(
                sum_simple("/net/cnat-backend-sessions-created", legacy_trk), 0
            )
        finally:
            self.vapi.cnat_session_purge()
            tr_legacy.remove_vpp_config()

        # 2. Verify API metrics config setter/getter across all flag combinations
        for f in (0, 1, 2, 3):
            self.vapi.cnat_set_metrics_config(flags=f)
            self.assertEqual(self.vapi.cnat_get_metrics_config().flags, f)

        tr = TranslationV2(
            self,
            TCP,
            EndpointV2(ip="30.0.0.95", port=80, fib_table=0),
            [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    0,
                    1,
                ),
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_B),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_B),
                    0,
                    1,
                ),
            ],
            lb_type=maglev,
            flags=1,
        ).add_vpp_config()

        try:
            dumped = tr.query_vpp_config()
            self.assertIsNotNone(dumped)
            self.assertEqual(len(dumped.paths), 2)
            trk0 = dumped.paths[0].trk_index
            trk1 = dumped.paths[1].trk_index
            self.assertGreater(trk0, 0)
            self.assertGreater(trk1, 0)
            self.assertNotEqual(trk0, trk1)
            self.assertTrue(dumped.paths[0].flags & ept_active)
            self.assertTrue(dumped.paths[1].flags & ept_active)

            # Send 10 packets on each of 4 TCP flows (40 forward packets = 4000 L3 bytes)
            ret_specs = []
            for idx in range(4):
                sport = 53000 + idx
                pkts = [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=c4, dst="30.0.0.95")
                    / TCP(sport=sport, dport=80, flags="S" if n == 0 else "A")
                    / Raw(fwd_payload)
                    for n in range(10)
                ]
                self.pg1.enable_capture()
                self.pg2.enable_capture()
                self.pg0.add_stream(pkts)
                self.pg_start()
                cap_a = self.pg1._get_capture()
                cap_b = self.pg2._get_capture()
                rxs_a = cap_a.res if cap_a else []
                rxs_b = cap_b.res if cap_b else []
                if len(rxs_a) == 10:
                    ret_specs.append(
                        (self.pg1, "02:01:00:00:00:11", rxs_a[0][TCP].sport)
                    )
                else:
                    self.assertEqual(len(rxs_b), 10)
                    ret_specs.append(
                        (self.pg2, "02:02:00:00:00:11", rxs_b[0][TCP].sport)
                    )

            # Send 5 return packets per flow (20 return packets = 4000 L3 bytes)
            for pg_be, mac_be, alloc_sport in ret_specs:
                reps = [
                    Ether(src=mac_be, dst=pg_be.local_mac)
                    / IP(src="10.0.0.11", dst="10.0.0.250")
                    / TCP(sport=8080, dport=alloc_sport, flags="SA" if n == 0 else "A")
                    / Raw(ret_payload)
                    for n in range(5)
                ]
                self.send_and_expect(pg_be, reps, self.pg0)

            self.assertEqual(sum_combined("/net/cnat-translation", tr.id), (40, 4000))
            self.assertEqual(
                sum_combined("/net/cnat-translation-tx", tr.id), (20, 4000)
            )

            b0_rx = sum_combined("/net/cnat-backend-rx", trk0)
            b1_rx = sum_combined("/net/cnat-backend-rx", trk1)
            b0_tx = sum_combined("/net/cnat-backend-tx", trk0)
            b1_tx = sum_combined("/net/cnat-backend-tx", trk1)
            self.assertEqual(b0_rx[0] + b1_rx[0], 40)
            self.assertEqual(b0_rx[1] + b1_rx[1], 4000)
            self.assertEqual(b0_tx[0] + b1_tx[0], 20)
            self.assertEqual(b0_tx[1] + b1_tx[1], 4000)

            self.assertEqual(
                sum_simple("/net/cnat-translation-sessions-created", tr.id), 4
            )
            self.assertEqual(
                sum_simple("/net/cnat-backend-sessions-created", trk0)
                + sum_simple("/net/cnat-backend-sessions-created", trk1),
                4,
            )

            # 3. Disable metrics via API: established packet does not increment any
            #    counter, while a new flow uses legacy first-packet accounting ONLY on
            #    /net/cnat-translation and purging while off still increments freed=4!
            self.vapi.cnat_set_metrics_config(flags=0)
            pkt_off = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c4, dst="30.0.0.95")
                / TCP(sport=53000, dport=80, flags="A")
                / Raw(fwd_payload)
            )
            self.pg1.enable_capture()
            self.pg2.enable_capture()
            self.pg0.add_stream([pkt_off])
            self.pg_start()
            self.pg1._get_capture()
            self.pg2._get_capture()
            self.assertEqual(sum_combined("/net/cnat-translation", tr.id), (40, 4000))

            # New 3-packet flow while metrics=off: /net/cnat-translation adds (1, 100),
            # sessions-created stays 4, and backend counters stay untouched
            pkts_new_off = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c4, dst="30.0.0.95")
                / TCP(sport=53999, dport=80, flags="S" if n == 0 else "A")
                / Raw(fwd_payload)
                for n in range(3)
            ]
            self.pg1.enable_capture()
            self.pg2.enable_capture()
            self.pg0.add_stream(pkts_new_off)
            self.pg_start()
            self.pg1._get_capture()
            self.pg2._get_capture()
            self.assertEqual(sum_combined("/net/cnat-translation", tr.id), (41, 4100))
            self.assertEqual(
                sum_simple("/net/cnat-translation-sessions-created", tr.id), 4
            )

            # Purge sessions while metrics=off, then re-enable metrics=all:
            # sessions-freed MUST match sessions-created (4 == 4, zero drift;
            # the 53999 session created while metrics=off does not inflate freed)
            self.vapi.cnat_session_purge()
            self.vapi.cnat_set_metrics_config(flags=3)
            self.assertEqual(
                sum_simple("/net/cnat-translation-sessions-freed", tr.id), 4
            )
            self.assertEqual(
                sum_simple("/net/cnat-backend-sessions-freed", trk0)
                + sum_simple("/net/cnat-backend-sessions-freed", trk1),
                4,
            )

            # 4. Drain all backends -> drops-no-backends must increment
            tr.paths = [
                (
                    EndpointV2(ip="10.0.0.250", port=0, fib_table=self.VRF_A),
                    EndpointV2(ip="10.0.0.11", port=8080, fib_table=self.VRF_A),
                    int(ept_drain),
                    1,
                )
            ]
            tr.add_vpp_config()
            drop_pkts = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=c4, dst="30.0.0.95")
                / TCP(sport=54000 + i, dport=80, flags="S")
                for i in range(3)
            ]
            self.send_and_assert_no_replies(self.pg0, drop_pkts)
            self.assertEqual(
                sum_simple("/net/cnat-translation-drops-no-backends", tr.id), 3
            )

            # 5. Debug-ASSERT guard: a forward session (CNAT_LOOKUP_IS_OK, flow_id != 0)
            #    hitting ip4-cnat-return must drop cleanly via UNKNOWN_SESSION, never crash
            vrf_a_fib = None
            for line in self.vapi.cli("show ip fib table 101").splitlines():
                if "fib_index:" in line and "ipv4-VRF:101" in line:
                    vrf_a_fib = int(line.split("fib_index:")[1].split(",")[0].strip())
                    break
            self.assertIsNotNone(vrf_a_fib)
            snat_configured = False
            try:
                self.vapi.cnat_set_snat_addresses_v2(
                    fwd_fib_index=vrf_a_fib,
                    ret_fib_index=vrf_a_fib,
                    snat_ip4="10.0.0.249",
                    sw_if_index=INVALID_INDEX,
                    flags=0,
                )
                snat_configured = True
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=self.pg1.sw_if_index, enable_disable=1
                )
                err_ret = "/err/ip4-cnat-return/unknown session"
                before_ret = self.statistics.get_err_counter(err_ret)
                # Packet 1 allocates forward session (IS_NEW); Packet 2 hits IS_OK with flow_id != 0
                fwd_to_ret = (
                    Ether(src="02:01:00:00:00:12", dst=self.pg1.local_mac)
                    / IP(src="10.0.0.12", dst="10.0.0.249")
                    / TCP(sport=55555, dport=9000, flags="S")
                )
                self.send_and_assert_no_replies(self.pg1, [fwd_to_ret, fwd_to_ret])
                after_ret = self.statistics.get_err_counter(err_ret)
                self.assertEqual(after_ret - before_ret, 2)
            finally:
                self.vapi.feature_cnat_enable_disable(
                    sw_if_index=self.pg1.sw_if_index, enable_disable=0
                )
                self.vapi.cnat_session_purge()
                if snat_configured:
                    self.vapi.cnat_set_snat_addresses_v2(
                        fwd_fib_index=vrf_a_fib,
                        ret_fib_index=vrf_a_fib,
                        snat_ip4="0.0.0.0",
                        sw_if_index=INVALID_INDEX,
                        flags=0,
                    )
        finally:
            self.vapi.cnat_session_purge()
            self.vapi.cnat_set_metrics_config(flags=0)
            tr.remove_vpp_config()


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
