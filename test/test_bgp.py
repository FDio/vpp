#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import json
import re
import socket
import struct
import unittest
from ipaddress import ip_address, ip_network

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import ARP, Ether
from scapy.layers.vxlan import VXLAN
from scapy.packet import Raw
from scapy.utils6 import in6_getnsma, in6_getnsmac

import bgp_speaker
from asfframework import VppTestRunner
from bgp_speaker import BgpSpeaker, BmpStation, RtrCache
from config import config
from framework import VppTestCase
from vpp_papi_provider import CliFailedCommandError
from test_pipe import VppPipe
from vpp_ip_route import VppIpTable, VppIpRoute, VppRoutePath, find_route
from vpp_papi import VppEnum
from vpp_yaml_testcase import VppYamlTestCase

AS_A = 65001
AS_B = 4200000001
AS_C = 65003
AS_TRANS = 23456
ID_A = "10.0.0.1"
ID_B = "10.0.0.2"
ID_C = "10.0.0.3"


@unittest.skipIf("bgp" in config.excluded_plugins, "Exclude BGP plugin tests")
class TestBGP(VppTestCase):
    """BGP Test Case

    Two speakers, A in VRF 0 and B with its own ASN in VRF 1, peer over
    loopbacks which reach each other through routes between the tables.
    Some tests add a third one, C in VRF 2, which reaches both over IPv4.
    """

    @classmethod
    def setUpClass(cls):
        super(TestBGP, cls).setUpClass()
        cls.create_loopback_interfaces(3)
        for i in cls.lo_interfaces:
            i.admin_up()

    @classmethod
    def tearDownClass(cls):
        for i in cls.lo_interfaces:
            i.admin_down()
        super(TestBGP, cls).tearDownClass()

    def setUp(self):
        super(TestBGP, self).setUp()
        for table_id in (1, 2):
            VppIpTable(self, table_id).add_vpp_config()
            VppIpTable(self, table_id, is_ip6=1).add_vpp_config()
        for table_id, i in enumerate(self.lo_interfaces):
            i.set_table_ip4(table_id)
            i.set_table_ip6(table_id)
            i.config_ip4()
            i.config_ip6()
        VppIpRoute(
            self,
            self.loop1.local_ip4,
            32,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=1)],
        ).add_vpp_config()
        self.route_to_a = VppIpRoute(
            self,
            self.loop0.local_ip4,
            32,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=0)],
            table_id=1,
        )
        self.route_to_a.add_vpp_config()
        VppIpRoute(
            self,
            self.loop1.local_ip6,
            128,
            [VppRoutePath("::", 0xFFFFFFFF, nh_table_id=1)],
        ).add_vpp_config()
        VppIpRoute(
            self,
            self.loop0.local_ip6,
            128,
            [VppRoutePath("::", 0xFFFFFFFF, nh_table_id=0)],
            table_id=1,
        ).add_vpp_config()
        for i, table_id, nh_table_id in [
            (self.loop2, 0, 2),
            (self.loop2, 1, 2),
            (self.loop0, 2, 0),
            (self.loop1, 2, 1),
        ]:
            VppIpRoute(
                self,
                i.local_ip4,
                32,
                [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=nh_table_id)],
                table_id=table_id,
            ).add_vpp_config()
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")
        self.cli(f"set bgp asn {AS_B} router-id {ID_B} vrf 1")

    def tearDown(self):
        self.cli("delete bgp")
        for i in self.lo_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.set_table_ip4(0)
            i.set_table_ip6(0)
        super(TestBGP, self).tearDown()

    def cli(self, cmd):
        reply = self.vapi.cli(cmd)
        self.assertNotIn("error", reply.lower(), f"{cmd}: {reply}")
        return reply

    def add_peers(self, a="", b=""):
        """A peers with B and B with A, with the extra arguments"""
        self.cli(
            f"set bgp neighbor {self.loop1.local_ip4} remote-as {AS_B} "
            f"local-address {self.loop0.local_ip4} {a}"
        )
        self.cli(
            f"set bgp neighbor {self.loop0.local_ip4} remote-as {AS_A} vrf 1 "
            f"local-address {self.loop1.local_ip4} {b}"
        )

    def add_ibgp_peers(self, ip6=False, a="", b=""):
        """A and B in the same AS, over IPv6 if ip6"""
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")
        la, lb = self.loop0, self.loop1
        if ip6:
            ia, ib = la.local_ip6, lb.local_ip6
        else:
            ia, ib = la.local_ip4, lb.local_ip4
        self.cli(f"set bgp neighbor {ib} remote-as {AS_A} local-address {ia} {a}")
        self.cli(f"set bgp neighbor {ia} remote-as {AS_A} vrf 1 local-address {ib} {b}")
        return ia, ib

    def routes(self, vrf):
        rows = json.loads(self.vapi.cli("show bgp routes | json"))
        return {r["prefix"]: r for r in rows if r["vrf"] == vrf}

    def neighbors(self):
        return json.loads(self.vapi.cli("show bgp neighbors | json"))

    def neighbor(self, vrf):
        return [n for n in self.neighbors() if n["vrf"] == vrf][0]

    def wait_for(self, fn, timeout=20, remark=""):
        step = 0.2
        for i in range(int(timeout / step)):
            v = fn()
            if v:
                return v
            self.virtual_sleep(step)
        self.fail(f"timed out waiting for {remark}")

    def established(self):
        return all(n["state"] == "established" for n in self.neighbors())

    def wait_established(self):
        self.wait_for(self.established, remark="established sessions")

    def test_established(self):
        """Session of two speakers"""
        self.add_peers()
        self.wait_established()

        a, b = self.neighbor(0), self.neighbor(1)
        self.assertEqual(a["remote_as"], AS_B)
        self.assertEqual(b["remote_as"], AS_A)
        self.assertEqual(a["afs"], "ipv4-unicast")
        self.assertEqual(b["afs"], "ipv4-unicast")

        rows = json.loads(self.vapi.cli("show bgp | json"))
        self.assertEqual(
            [(r["vrf"], r["asn"], r["established"]) for r in rows],
            [(0, AS_A, 1), (1, AS_B, 1)],
        )

        # keepalives are sent each third of the negotiated hold time
        n = a["msgs_in"]
        self.virtual_sleep(31)
        self.assertGreater(self.neighbor(0)["msgs_in"], n)

    def test_keepalive(self):
        """Hold time and keepalives"""
        self.add_peers("hold-time 3", "hold-time 9")
        self.wait_established()
        n = self.neighbor(1)["msgs_in"]
        self.virtual_sleep(5)
        self.assertTrue(self.established())
        self.assertGreater(self.neighbor(1)["msgs_in"], n + 3)

    def test_bad_peer_as(self):
        """OPEN with the wrong AS"""
        self.cli(
            f"set bgp neighbor {self.loop1.local_ip4} remote-as {AS_B} "
            f"local-address {self.loop0.local_ip4}"
        )
        self.cli(
            f"set bgp neighbor {self.loop0.local_ip4} remote-as 65099 vrf 1 "
            f"local-address {self.loop1.local_ip4}"
        )
        self.wait_for(
            lambda: "bad peer AS" in self.neighbor(0)["last_error"],
            remark="bad peer AS notification",
        )
        self.assertIn("received", self.neighbor(0)["last_error"])
        self.assertIn("sent", self.neighbor(1)["last_error"])
        self.assertNotEqual(self.neighbor(0)["state"], "established")

    def test_clear_and_delete(self):
        """Reset and deletion of a peer"""
        self.add_peers()
        self.wait_established()

        self.cli(f"clear bgp neighbor {self.loop1.local_ip4}")
        self.wait_for(
            lambda: "administrative reset" in self.neighbor(1)["last_error"],
            remark="reset notification",
        )
        self.wait_established()

        self.cli(f"delete bgp neighbor {self.loop1.local_ip4}")
        self.wait_for(
            lambda: "peer de-configured" in self.neighbor(1)["last_error"],
            remark="de-configured notification",
        )
        self.assertNotEqual(self.neighbor(1)["state"], "established")

    def test_shutdown(self):
        """Shutdown of a peer"""
        self.add_peers()
        self.wait_established()
        self.add_peers(a="shutdown")
        self.wait_for(
            lambda: "administrative shutdown" in self.neighbor(1)["last_error"],
            remark="shutdown notification",
        )
        self.assertEqual(self.neighbor(0)["state"], "idle")
        self.add_peers()
        self.wait_established()

    def test_md5(self) -> None:
        """TCP-MD5 keys"""
        # Python may use a different crypto provider, so probe VPP's hash engine.
        md5_status = self.vapi.cli("test tcp md5-available").strip()
        if md5_status == "MD5 unavailable":
            self.skipTest("MD5 unavailable in VPP crypto engine")
        self.assertEqual(md5_status, "MD5 available")

        key = "key algorithm tcp-md5 secret"
        self.add_peers(f"{key} bgp-secret", f"{key} bgp-secret")
        self.wait_established()

        # with different keys the segments are dropped
        self.add_peers(f"{key} bgp-secret", f"{key} other-secret")
        self.virtual_sleep(3)
        self.assertNotEqual(self.neighbor(0)["state"], "established")

        def half_opens():
            return self.vapi.cli("show session verbose").count("SYN_SENT")

        # the connects with the old key are aborted, none is left
        self.wait_for(half_opens, remark="a connect with the old key")
        self.add_peers(f"{key} bgp-secret", f"{key} bgp-secret")
        self.wait_established()
        self.wait_for(lambda: half_opens() == 0, remark="no connect left")

    def test_ao(self):
        """TCP-AO keys"""
        key = "key algorithm aes-128-cmac-96 secret bgp-secret"
        self.add_peers(f"{key} send-id 1 recv-id 2", f"{key} send-id 2 recv-id 1")
        self.wait_established()

    def ao_keys(self):
        """(keys, send-id, recv-id) of the established TCP-AO connections, the
        KeyIDs of the key they send with"""
        keys, established = [], False
        for line in self.vapi.cli("show session verbose 2").splitlines():
            # the first line of a connection, with its state
            if "][T]" in line:
                established = "ESTABLISHED" in line
            m = re.search(r"ao:\s+keys (\d+) send-id (\d+) recv-id (\d+)", line)
            if m and established:
                keys.append(tuple(int(x) for x in m.groups()))
        return sorted(keys)

    def test_ao_rollover(self):
        """TCP-AO keys change without a restart"""

        def keys(secret, send_id, recv_id):
            key = f"key algorithm aes-128-cmac-96 secret {secret}"
            return (
                f"{key} send-id {send_id} recv-id {recv_id}",
                f"{key} send-id {recv_id} recv-id {send_id}",
            )

        def add_peers(*ab):
            # keepalives each 3 seconds carry the RNextKeyIDs
            a = " ".join(k[0] for k in ab)
            b = " ".join(k[1] for k in ab)
            self.add_peers(f"hold-time 9 {a}", f"hold-time 9 {b}")

        first, second, third = (
            keys("first", 1, 2),
            keys("second", 3, 4),
            keys("third", 5, 6),
        )
        add_peers(first)
        self.wait_established()
        self.assertEqual(self.ao_keys(), [(1, 1, 2), (1, 2, 1)])
        uptime = [n["uptime"] for n in self.neighbors()]

        # the new key is the preferred one, both sides move to it
        add_peers(second, first)
        self.wait_for(
            lambda: self.ao_keys() == [(2, 3, 4), (2, 4, 3)],
            remark="the new keys in use",
        )

        # the old key is deleted once it is not in use
        add_peers(second)
        self.wait_for(
            lambda: self.ao_keys() == [(1, 3, 4), (1, 4, 3)],
            remark="the old keys deleted",
        )
        # the sessions did not restart
        for n, up in zip(self.neighbors(), uptime):
            self.assertEqual(n["state"], "established")
            self.assertEqual(n["last_error"], "-")
            self.assertGreater(n["uptime"], up)

        # a key in use can not be deleted, the session restarts with the new one
        add_peers(third)
        self.wait_for(
            lambda: self.established() and self.ao_keys() == [(1, 5, 6), (1, 6, 5)],
            remark="the session with the third keys",
        )
        self.assertIn("configuration change", self.neighbor(0)["last_error"])

    def test_ttl_security(self):
        """GTSM"""
        self.add_peers("ttl-security 1", "ttl-security 1")
        self.wait_established()

    def test_ipv6(self):
        """IPv6 unicast over an IPv4 session"""
        self.add_peers(
            "address-family ipv4-unicast address-family ipv6-unicast",
            "address-family ipv6-unicast",
        )
        self.wait_established()
        self.assertEqual(self.neighbor(0)["afs"], "ipv6-unicast")

    def test_ibgp_routes(self):
        """Routes of an iBGP session"""
        self.cli("set bgp network 192.0.2.0/24")
        self.cli("set bgp network 198.51.100.1/24")
        ia, ib = self.add_ibgp_peers()
        self.wait_established()

        r = self.wait_for(
            lambda: len(self.routes(1)) == 2 and self.routes(1), remark="routes of A"
        )
        self.assertEqual(sorted(r), ["192.0.2.0/24", "198.51.100.0/24"])
        r = r["192.0.2.0/24"]
        self.assertEqual(r["best"], "*")
        self.assertEqual(r["from"], ia)
        self.assertEqual(r["next_hop"], ia)
        self.assertEqual(r["local_pref"], 100)
        self.assertEqual(r["as_path"], "")
        self.assertEqual(r["origin"], "igp")
        self.assertEqual(self.routes(0)["192.0.2.0/24"]["from"], "local")

        # the route of an iBGP peer is in the FIB with the source of iBGP
        self.assertTrue(find_route(self, "192.0.2.0", 24, table_id=1))
        self.assertIn("bgp-ibgp", self.cli("show ip fib table 1 192.0.2.0/24"))
        self.assertFalse(find_route(self, "192.0.2.0", 24, table_id=0))

        # a network of B, and the withdrawal of one of A
        self.cli("set bgp network 203.0.113.0/24 vrf 1")
        self.cli("delete bgp network 198.51.100.0/24")
        self.wait_for(
            lambda: "198.51.100.0/24" not in self.routes(1)
            and "203.0.113.0/24" in self.routes(0),
            remark="update of the routes",
        )
        self.assertEqual(self.routes(0)["203.0.113.0/24"]["next_hop"], ib)
        self.assertFalse(find_route(self, "198.51.100.0", 24, table_id=1))
        self.assertTrue(find_route(self, "203.0.113.0", 24, table_id=0))

        # the routes of a peer go with its session
        self.cli(f"delete bgp neighbor {ia} vrf 1")
        self.wait_for(
            lambda: list(self.routes(1)) == ["203.0.113.0/24"],
            remark="routes of A gone",
        )
        self.wait_for(
            lambda: list(self.routes(0)) == ["192.0.2.0/24"], remark="routes of B gone"
        )
        self.assertFalse(find_route(self, "192.0.2.0", 24, table_id=1))
        self.assertFalse(find_route(self, "203.0.113.0", 24, table_id=0))

    def test_next_hop_tracking(self):
        """Routes whose next hop is unreachable are not used"""
        self.cli("set bgp network 192.0.2.0/24")
        self.add_ibgp_peers()
        self.wait_established()
        self.wait_for(
            lambda: find_route(self, "192.0.2.0", 24, table_id=1), remark="route of A"
        )

        # the session lives on until its hold time expires
        self.route_to_a.remove_vpp_config()
        self.wait_for(
            lambda: self.routes(1)["192.0.2.0/24"]["best"] == "unreachable",
            remark="unreachable next hop",
        )
        self.assertFalse(find_route(self, "192.0.2.0", 24, table_id=1))

        self.route_to_a.add_vpp_config()
        self.wait_for(
            lambda: find_route(self, "192.0.2.0", 24, table_id=1),
            remark="reachable next hop",
        )
        self.assertEqual(self.routes(1)["192.0.2.0/24"]["best"], "*")

    def test_ibgp_ipv6_routes(self):
        """Routes of an iBGP session over IPv6"""
        self.cli("set bgp network 2001:db8:1::/48")
        self.cli("set bgp network 192.0.2.0/24")
        ia, ib = self.add_ibgp_peers(ip6=True)
        self.wait_established()
        self.assertEqual(self.neighbor(1)["afs"], "ipv6-unicast")

        r = self.wait_for(lambda: self.routes(1), remark="routes of A")
        self.assertEqual(list(r), ["2001:db8:1::/48"])
        self.assertEqual(r["2001:db8:1::/48"]["next_hop"], ia)

        self.cli("delete bgp network 2001:db8:1::/48")
        self.wait_for(lambda: not self.routes(1), remark="withdrawal")

    def test_ebgp_no_policy(self):
        """No routes go to or come from an eBGP peer without a policy"""
        self.cli("set bgp network 192.0.2.0/24")
        self.cli("set bgp network 203.0.113.0/24 vrf 1")
        self.add_peers()
        self.wait_established()
        self.virtual_sleep(2)
        self.assertEqual(list(self.routes(0)), ["192.0.2.0/24"])
        self.assertEqual(list(self.routes(1)), ["203.0.113.0/24"])

    def fib_next_hops(self, prefix, table_id=0):
        """the next hops of the speakers of the route in the FIB"""
        out = self.vapi.cli(f"show ip fib table {table_id} {prefix}")
        addrs = [i.local_ip4 for i in self.lo_interfaces]
        return sorted(a for a in addrs if f"via {a} " in out)

    def test_multipath(self):
        """ECMP of the routes of two eBGP peers"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        pol = "import-policy all export-policy all"
        self.cli(f"set bgp asn {AS_A} router-id {ID_A} maximum-paths 4")
        self.cli(f"set bgp asn {AS_B} router-id {ID_C} vrf 2")
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp neighbor {b} remote-as {AS_B} local-address {a} {pol}")
        self.cli(f"set bgp neighbor {c} remote-as {AS_B} local-address {a} {pol}")
        self.cli(f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} {pol}")
        self.cli(f"set bgp neighbor {a} remote-as {AS_A} vrf 2 local-address {c} {pol}")
        self.cli("set bgp network 192.0.2.0/24 vrf 1")
        self.cli("set bgp network 192.0.2.0/24 vrf 2")
        self.wait_established()

        # the routes of B and C are equal up to the router ID
        prefix = "192.0.2.0/24"
        self.wait_for(
            lambda: self.fib_next_hops(prefix) == sorted([b, c]), remark="both paths"
        )
        rows = json.loads(self.vapi.cli("show bgp routes | json"))
        best = [r["from"] for r in rows if r["vrf"] == 0 and r["best"] == "*"]
        self.assertEqual(best, [b])

        # only the best one with one path
        self.cli(f"set bgp asn {AS_A} router-id {ID_A} maximum-paths 1")
        self.wait_for(lambda: self.fib_next_hops(prefix) == [b], remark="the best path")
        self.cli(f"set bgp asn {AS_A} router-id {ID_A} maximum-paths 4")
        self.wait_for(
            lambda: self.fib_next_hops(prefix) == sorted([b, c]), remark="both again"
        )

        # a longer AS path is not used
        self.cli("set bgp policy longer term 10 prepend 1")
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 2 local-address {c} "
            "import-policy all export-policy longer"
        )
        self.wait_for(
            lambda: self.fib_next_hops(prefix) == [b], remark="the shorter path"
        )
        for n in self.neighbors():
            self.assertEqual(n["state"], "established")

    def test_route_reflection(self):
        """A reflects the routes of B to C, RFC 4456"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")
        self.cli(f"set bgp asn {AS_A} router-id {ID_C} vrf 2")
        self.cli("set bgp network 192.0.2.0/24 vrf 1")

        def add_peers(b_client, c_client):
            for addr, vrf, client in ((b, 1, b_client), (c, 2, c_client)):
                flag = "route-reflector-client" if client else ""
                self.cli(
                    f"set bgp neighbor {addr} remote-as {AS_A} local-address {a} {flag}"
                )
                self.cli(
                    f"set bgp neighbor {a} remote-as {AS_A} vrf {vrf} local-address {addr}"
                )
            self.wait_established()

        # the route of a client goes to the other clients
        add_peers(True, True)
        r = self.wait_for(
            lambda: self.routes(2).get("192.0.2.0/24"), remark="route of B"
        )
        self.assertEqual(r["from"], a)
        self.assertEqual(r["next_hop"], b)
        self.assertEqual(r["originator_id"], ID_B)
        self.assertEqual(r["cluster_list"], ID_A)
        self.assertEqual(self.fib_next_hops("192.0.2.0/24", 2), [b])
        self.assertNotIn("originator_id", self.routes(0)["192.0.2.0/24"])
        # B does not get its own route back
        self.assertEqual(list(self.routes(1)), ["192.0.2.0/24"])
        self.assertEqual(self.routes(1)["192.0.2.0/24"]["from"], "local")

        # not between two non-clients
        add_peers(False, False)
        self.virtual_sleep(2)
        self.assertNotIn("192.0.2.0/24", self.routes(2))

        # from a non-client to a client
        add_peers(False, True)
        self.wait_for(lambda: self.routes(2).get("192.0.2.0/24"), remark="route of B")

        # a client is an iBGP peer
        with self.assertRaisesRegex(CliFailedCommandError, "iBGP"):
            self.vapi.cli(
                f"set bgp neighbor 192.0.2.99 remote-as {AS_B} route-reflector-client"
            )

    def groups(self, vrf):
        rows = json.loads(self.vapi.cli("show bgp update-groups | json"))
        return [r for r in rows if r["vrf"] == vrf]

    def test_update_groups(self):
        """Peers whose routes are the same share their UPDATEs"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        prefix = "198.51.100.0/24"
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")
        self.cli(f"set bgp asn {AS_A} router-id {ID_C} vrf 2")
        self.cli(f"set bgp network {prefix}")
        self.cli("set bgp policy none term 10 reject")

        def add_peers(c_policy=""):
            for addr, vrf, pol in ((b, 1, ""), (c, 2, c_policy)):
                self.cli(
                    f"set bgp neighbor {addr} remote-as {AS_A} local-address {a} {pol}"
                )
                self.cli(
                    f"set bgp neighbor {a} remote-as {AS_A} vrf {vrf} local-address {addr}"
                )

        # B and C are in one group of A
        add_peers()
        self.wait_established()
        for vrf in (1, 2):
            self.wait_for(lambda: prefix in self.routes(vrf), remark=f"route in {vrf}")
        groups = self.groups(0)
        self.assertEqual(len(groups), 1)
        self.assertEqual(sorted(groups[0]["neighbors"].split()), [b, c])
        self.assertEqual(groups[0]["routes"], 1)

        # C moves to a group of its own with its export policy, the route is
        # withdrawn from C only, and C comes back without it
        add_peers("export-policy none")
        self.wait_for(lambda: prefix not in self.routes(2), remark="withdrawal")
        self.assertIn(prefix, self.routes(1))
        groups = {g["neighbors"]: g for g in self.groups(0)}
        self.assertEqual(sorted(groups), [b, c])
        self.assertEqual(groups[c]["routes"], 0)
        add_peers()
        self.wait_for(lambda: prefix in self.routes(2), remark="route again")
        self.assertEqual(len(self.groups(0)), 1)
        for n in self.neighbors():
            self.assertEqual(n["state"], "established")

    def clear_session(self, local_ip):
        """closes the TCP connection of the BGP session from the address as
        if it failed, no NOTIFICATION is sent"""
        for line in self.vapi.cli("show session verbose").splitlines():
            m = re.match(r"\[(\d+):(\d+)\]\[T\] (\S+):\d+->\S+\s+ESTABLISHED", line)
            if m and m.group(3) == local_ip:
                self.cli(f"clear session thread {m.group(1)} session {m.group(2)}")
                return
        self.fail(f"no session from {local_ip}")

    def test_graceful_restart(self):
        """The routes of a peer stay while its session restarts, RFC 4724"""
        b = self.loop1.local_ip4
        x, y = "192.0.2.0/24", "198.51.100.0/24"
        pol = "import-policy all export-policy all"
        self.cli(f"set bgp asn {AS_B} router-id {ID_B} restart-time 10 vrf 1")
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp network {x} vrf 1")
        self.cli(f"set bgp network {y} vrf 1")
        self.add_peers(pol, pol)
        self.wait_established()
        self.wait_for(lambda: sorted(self.routes(0)) == [x, y], remark="routes of B")

        # the session fails, A keeps the routes of B as stale ones, and B
        # deletes one of them while it is down
        self.clear_session(b)
        self.wait_for(
            lambda: self.neighbor(0)["state"] != "established", remark="session down"
        )
        r = self.routes(0)
        self.assertEqual(sorted(r), [x, y])
        self.assertEqual([r[x]["stale"], r[y]["stale"]], ["stale", "stale"])
        self.assertTrue(find_route(self, "198.51.100.0", 24))
        self.cli(f"delete bgp network {y} vrf 1")

        # the route which B does not send again goes with its End-of-RIB
        self.wait_established()
        self.wait_for(
            lambda: list(self.routes(0)) == [x] and "stale" not in self.routes(0)[x],
            remark="the routes after the restart",
        )
        self.assertTrue(find_route(self, "192.0.2.0", 24))
        self.assertFalse(find_route(self, "198.51.100.0", 24))

        # the routes go when B does not come back in its restart time
        self.clear_session(b)
        self.add_peers(pol, f"{pol} shutdown")
        self.virtual_sleep(5)
        self.assertEqual(list(self.routes(0)), [x])
        self.wait_for(lambda: not self.routes(0), remark="the routes gone")
        self.assertFalse(find_route(self, "192.0.2.0", 24))

    def add_chain(self, a="", b0="", b2="", c=""):
        """A - B - C, each in its own AS, with the extra arguments"""
        la, lb, lc = (i.local_ip4 for i in self.lo_interfaces)
        pol = "import-policy all export-policy all"
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp asn {AS_C} router-id {ID_C} vrf 2")
        self.add_peers(f"{pol} {a}", f"{pol} {b0}")
        self.cli(
            f"set bgp neighbor {lc} remote-as {AS_C} vrf 1 local-address {lb} {pol} {b2}"
        )
        self.cli(
            f"set bgp neighbor {lb} remote-as {AS_B} vrf 2 local-address {lc} {pol} {c}"
        )

    def wait_path(self, vrf, prefix, as_path):
        self.wait_for(
            lambda: self.routes(vrf).get(prefix, {}).get("as_path") == as_path,
            remark=f"{prefix} in VRF {vrf} with the AS path '{as_path}'",
        )

    def test_capabilities(self):
        """Capabilities of both speakers"""
        self.add_peers()
        self.wait_established()
        for n in self.neighbors():
            for cap in (
                "extended-message",
                "enhanced-route-refresh",
                "long-lived-graceful-restart",
            ):
                self.assertIn(cap, n["capabilities"])

    def test_next_hop_self(self):
        """next-hop-self to an iBGP peer"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        self.cli("set bgp policy all term 10")
        # B and C are in one AS, A in another one
        self.cli(f"set bgp asn {AS_B} router-id {ID_C} vrf 2")
        pol = "import-policy all export-policy all"
        self.add_peers(pol, pol)
        self.cli(f"set bgp neighbor {b} remote-as {AS_B} vrf 2 local-address {c}")
        self.cli(f"set bgp neighbor {c} remote-as {AS_B} vrf 1 local-address {b}")
        self.cli("set bgp network 192.0.2.0/24")
        self.wait_established()

        def next_hop(nh):
            self.wait_for(
                lambda: self.routes(2).get("192.0.2.0/24", {}).get("next_hop") == nh,
                remark=f"the next hop {nh}",
            )

        next_hop(a)
        up = self.neighbor(2)["uptime"]
        self.cli(
            f"set bgp neighbor {c} remote-as {AS_B} vrf 1 local-address {b} next-hop-self"
        )
        next_hop(b)
        self.assertGreaterEqual(self.neighbor(2)["uptime"], up)
        self.cli(f"set bgp neighbor {c} remote-as {AS_B} vrf 1 local-address {b}")
        next_hop(a)

    def test_local_as(self):
        """The AS of the speaker for one peer"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        x, y = "192.0.2.0/24", "198.51.100.0/24"
        self.cli(f"set bgp network {x}")
        self.cli(f"set bgp network {y} vrf 2")
        self.add_chain(b0="local-as 65100")
        # A sees B as AS 65100
        pol = "import-policy all export-policy all"
        self.cli(f"set bgp neighbor {b} remote-as 65100 local-address {a} {pol}")
        self.wait_established()
        self.wait_path(0, y, f"65100 {AS_C}")
        self.wait_path(2, x, f"{AS_B} {AS_A}")
        self.assertEqual(
            [
                n["local_as"]
                for n in self.neighbors()
                if n["vrf"] == 1 and a in n["address"]
            ],
            [65100],
        )

        # with its other AS in both directions
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} {pol} "
            "local-as 65100 dual-as prepend-inbound"
        )
        self.wait_path(0, y, f"65100 {AS_B} {AS_C}")
        self.wait_path(2, x, f"{AS_B} 65100 {AS_A}")

        for args in ("dual-as", f"local-as {AS_TRANS}"):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(f"set bgp neighbor {a} remote-as {AS_A} vrf 1 {args}")

    def test_allowas_in(self):
        """The own AS in received paths"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        x = "192.0.2.0/24"
        pol = "import-policy all export-policy all"
        self.cli(f"set bgp network {x}")
        self.add_chain()
        # C is another site of the AS of A
        self.cli(f"set bgp asn {AS_A} router-id {ID_C} vrf 2")
        self.cli(
            f"set bgp neighbor {c} remote-as {AS_A} vrf 1 local-address {b} {pol} allowas-out"
        )
        self.wait_established()
        self.virtual_sleep(2)
        self.assertNotIn(x, self.routes(2))

        # the route is asked for again without a restart
        up = self.neighbor(2)["uptime"]
        site = f"set bgp neighbor {b} remote-as {AS_B} vrf 2 local-address {c} {pol}"
        self.cli(f"{site} allowas-in 1")
        self.wait_path(2, x, f"{AS_B} {AS_A}")
        self.cli(site)
        self.wait_for(lambda: x not in self.routes(2), remark="the route refused")
        self.assertGreaterEqual(self.neighbor(2)["uptime"], up)

    def test_remove_private_as(self):
        """Private ASNs are not sent to a peer"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        x, y = "192.0.2.0/24", "198.51.100.0/24"
        pol = "import-policy all"
        self.cli(f"set bgp network {x}")
        self.cli(f"set bgp network {y}")
        self.cli("set bgp policy all term 10")
        # x has only private ASNs, y a public one as well
        self.cli("set bgp policy pub term 10 prefix 198.51.100.0/24 prepend 1")
        self.cli("set bgp policy pub term 20")
        self.cli(f"set bgp asn 64500 router-id {ID_B} vrf 1")
        self.cli(f"set bgp asn {AS_C} router-id {ID_C} vrf 2")
        self.cli(
            f"set bgp neighbor {b} remote-as 64500 local-address {a} {pol} export-policy all"
        )
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} "
            f"import-policy pub export-policy all"
        )
        self.cli(
            f"set bgp neighbor {b} remote-as 64500 vrf 2 local-address {c} {pol} "
            "export-policy all"
        )
        to_c = (
            f"set bgp neighbor {c} remote-as {AS_C} vrf 1 local-address {b} {pol} "
            "export-policy all"
        )
        self.cli(to_c)
        self.wait_established()
        self.wait_path(2, x, f"64500 {AS_A}")
        self.wait_path(2, y, f"64500 64500 {AS_A}")
        self.cli(f"{to_c} remove-private-as only-private")
        self.wait_path(2, x, "64500")
        self.assertEqual(self.routes(2)[y]["as_path"], f"64500 64500 {AS_A}")
        self.cli(f"{to_c} remove-private-as all")
        self.wait_path(2, y, "64500 64500")
        self.assertEqual(self.routes(2)[x]["as_path"], "64500")

    def test_advertisement_interval(self):
        """The changes of a network wait, its withdrawal does not"""
        x = "192.0.2.0/24"
        self.cli("set bgp policy all term 10")
        self.cli("set bgp policy med1 term 10 med 1")
        pol = "import-policy all export-policy"
        self.cli(f"set bgp network {x} vrf 1")
        self.add_peers(f"{pol} all", f"{pol} med1 advertisement-interval 30")
        self.wait_established()
        self.wait_for(lambda: self.routes(0).get(x, {}).get("med") == 1, remark="MED 1")

        self.cli("set bgp policy med1 term 10 med 2")
        self.virtual_sleep(10)
        self.assertEqual(self.routes(0)[x]["med"], 1)
        # only the last change is sent
        self.cli("set bgp policy med1 term 10 med 3")
        self.virtual_sleep(10)
        self.assertEqual(self.routes(0)[x]["med"], 1)
        self.wait_for(lambda: self.routes(0)[x]["med"] == 3, remark="MED 3")

        self.cli("set bgp policy med1 term 10 med 4")
        self.virtual_sleep(1)
        self.assertEqual(self.routes(0)[x]["med"], 3)
        self.cli(f"delete bgp network {x} vrf 1")
        self.wait_for(lambda: x not in self.routes(0), 3, remark="the withdrawal")
        self.cli(f"set bgp network {x} vrf 1")
        self.wait_for(lambda: self.routes(0).get(x, {}).get("med") == 4, 40, "MED 4")

    def test_peer_group(self):
        """Members of a peer group"""
        a, b = self.loop0.local_ip4, self.loop1.local_ip4
        x = "192.0.2.0/24"
        self.cli("set bgp policy all term 10")
        self.cli("set bgp policy med5 term 10 med 5")
        self.cli(f"set bgp network {x} vrf 1")
        group = f"set bgp peer-group up remote-as {AS_B} import-policy all export-policy all"
        self.cli(group)
        self.cli(f"set bgp neighbor {b} peer-group up local-address {a} hold-time 30")
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} "
            "import-policy all export-policy all"
        )
        self.wait_established()
        self.wait_for(lambda: x in self.routes(0), remark="the route of B")
        n = self.neighbor(0)
        self.assertEqual((n["remote_as"], n["peer_group"]), (AS_B, "up"))
        up = n["uptime"]

        def rows(what):
            return json.loads(self.vapi.cli(f"show bgp {what} | json"))

        self.assertEqual(rows("peer-groups")[0]["members"], 1)

        # a change of the group changes the member, without a restart here
        self.cli(group.replace("import-policy all", "import-policy med5"))
        self.wait_for(lambda: self.routes(0)[x]["med"] == 5, remark="the new policy")
        self.assertGreaterEqual(self.neighbor(0)["uptime"], up)

        # what the member has itself goes first
        self.cli(
            f"set bgp neighbor {b} peer-group up local-address {a} hold-time 30 "
            "import-policy all"
        )
        self.wait_for(
            lambda: self.routes(0)[x].get("med") != 5, remark="its own policy"
        )

        # a member needs a remote AS, and a used group stays
        for cmd in (
            "set bgp peer-group up import-policy all",
            "delete bgp peer-group up",
            f"set bgp neighbor {b} peer-group other",
        ):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(cmd)
        self.assertTrue(self.established())

        self.cli(f"{group} shutdown")
        self.wait_for(
            lambda: self.neighbor(0)["state"] == "idle", remark="the shutdown"
        )
        self.cli(f"delete bgp neighbor {b}")
        self.cli("delete bgp peer-group up")
        self.assertEqual(rows("peer-groups"), [])

    def test_dynamic_neighbors(self):
        """Neighbors of a listen range"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        x = "192.0.2.0/24"
        pol = "import-policy all export-policy all"
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp asn {AS_C} router-id {ID_C} vrf 2")
        self.cli(f"set bgp network {x} vrf 1")
        self.cli(f"set bgp peer-group spokes {pol} remote-as {AS_A} hold-time 30")
        net = ip_network(f"{a}/8", strict=False)
        self.cli(f"set bgp listen-range {net} peer-group spokes vrf 1 limit 1")

        def spoke(vrf):
            local = self.lo_interfaces[vrf].local_ip4
            self.cli(
                f"set bgp neighbor {b} remote-as {AS_B} vrf {vrf} local-address {local} "
                f"{pol} connect-retry 3 graceful-restart disable"
            )

        def of_b():
            return [n for n in self.neighbors() if n["vrf"] == 1]

        def listen_range():
            return json.loads(self.vapi.cli("show bgp listen-ranges | json"))[0]

        spoke(0)
        self.wait_for(lambda: x in self.routes(0), remark="the route of B")
        n = of_b()[0]
        self.assertEqual(
            (n["address"], n["peer_group"], n["dynamic"], n["state"]),
            (a, "spokes", "yes", "established"),
        )
        self.assertEqual(listen_range()["peers"], 1)

        # there is room for one of them
        spoke(2)
        self.wait_for(lambda: listen_range()["refused"], remark="a refused connection")
        self.assertEqual(len(of_b()), 1)

        # it goes with its session, and then C gets in with the wrong AS
        self.cli(f"delete bgp neighbor {b}")
        self.wait_for(
            lambda: "bad peer AS"
            in [n for n in self.neighbors() if n["vrf"] == 2][0]["last_error"],
            remark="the AS of C refused",
        )
        self.wait_for(lambda: not of_b(), remark="no neighbor of B")
        self.cli(
            f"set bgp peer-group spokes {pol} remote-as {AS_C} hold-time 30",
        )
        self.wait_for(lambda: x in self.routes(2), remark="the route of B")

        # with the range
        self.cli(f"delete bgp listen-range {net} vrf 1")
        self.assertEqual(of_b(), [])
        self.wait_for(lambda: x not in self.routes(2), remark="the route gone")
        self.cli("delete bgp peer-group spokes")

    def test_dynamic_neighbors_keys(self):
        """TCP-MD5 keys of a listen range"""
        a, b = self.loop0.local_ip4, self.loop1.local_ip4
        if self.vapi.cli("test tcp md5-available").strip() != "MD5 available":
            self.skipTest("MD5 unavailable in VPP crypto engine")
        key = "key algorithm tcp-md5 secret"
        net = ip_network(f"{a}/16", strict=False)
        self.cli(f"set bgp peer-group spokes remote-as {AS_A} {key} right")
        self.cli(f"set bgp listen-range {net} peer-group spokes vrf 1")
        peer = f"set bgp neighbor {b} remote-as {AS_B} local-address {a}"
        self.cli(f"{peer} {key} wrong")
        self.virtual_sleep(5)
        self.assertEqual(len(self.neighbors()), 1)
        self.cli(f"{peer} {key} right")
        self.wait_for(
            lambda: len(self.neighbors()) == 2 and self.established(),
            remark="the session with the right key",
        )

    def test_large_and_ext_communities(self):
        """Large and extended communities, in policies and to eBGP peers"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        prefix = "192.0.2.0/24"
        ext, ext_nt, large = "rt:65001:7", "0x4300000000000001", "65001:1:2"
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")
        self.cli(f"set bgp asn {AS_B} router-id {ID_C} vrf 2")
        self.cli("set bgp policy all term 10")
        self.cli(
            f"set bgp policy tag term 10 add-ext-community {ext} "
            f"add-ext-community {ext_nt} add-large-community {large}"
        )
        self.cli(f"set bgp policy pref term 10 large-community {large} local-pref 200")
        self.cli("set bgp policy pref term 20")
        pol = "import-policy all export-policy all"
        self.cli(
            f"set bgp neighbor {b} remote-as {AS_A} local-address {a} "
            "import-policy pref"
        )
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} "
            "export-policy tag"
        )
        self.cli(f"set bgp neighbor {c} remote-as {AS_B} local-address {a} {pol}")
        self.cli(f"set bgp neighbor {a} remote-as {AS_A} vrf 2 local-address {c} {pol}")
        self.cli(f"set bgp network {prefix} vrf 1")
        self.wait_established()

        # A matches the large community of the route of B
        r = self.wait_for(lambda: self.routes(0).get(prefix), remark="route of B")
        self.assertEqual(r["ext_communities"], f"{ext} {ext_nt}")
        self.assertEqual(r["large_communities"], large)
        self.assertEqual(r["local_pref"], 200)

        # and the extended one
        self.cli(f"set bgp policy pref term 10 ext-community {ext} med 50")
        self.wait_for(lambda: self.routes(0)[prefix]["med"] == 50, remark="med")

        # the non-transitive extended community does not go to eBGP
        r = self.wait_for(lambda: self.routes(2).get(prefix), remark="route at C")
        self.assertEqual(r["ext_communities"], ext)
        self.assertEqual(r["large_communities"], large)

    def test_maximum_prefix(self):
        """The session closes when a peer sends too many routes, RFC 4486"""
        nets = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]
        pol = "import-policy all export-policy all"
        limit = f"{pol} maximum-prefix 2 maximum-prefix-restart 10"
        self.cli("set bgp policy all term 10")
        for n in nets:
            self.cli(f"set bgp network {n} vrf 1")
        self.add_peers(limit, pol)

        # A closes the session and does not take a new one
        self.wait_for(
            lambda: "maximum number of prefixes"
            in self.neighbor(0).get("last_error", ""),
            remark="the limit",
        )
        self.assertNotEqual(self.neighbor(0)["state"], "established")
        self.assertEqual(self.routes(0), {})
        self.virtual_sleep(6)
        self.assertNotEqual(self.neighbor(0)["state"], "established")

        # it starts again after the restart time
        self.cli(f"delete bgp network {nets[2]} vrf 1")
        self.wait_established()
        self.wait_for(lambda: len(self.routes(0)) == 2, remark="two routes")
        self.assertEqual(self.neighbor(0)["prefixes"], 2)

        # a higher limit starts the session at once
        self.cli(f"set bgp network {nets[2]} vrf 1")
        self.wait_for(
            lambda: self.neighbor(0)["state"] != "established", remark="the limit again"
        )
        self.add_peers(f"{pol} maximum-prefix 5", pol)
        self.wait_established()
        self.wait_for(lambda: len(self.routes(0)) == 3, remark="three routes")

    def test_link_local(self):
        """Peers on IPv6 link-local addresses, RFC 2545"""
        ll_a, ll_b, global_b = "fe80::1", "fe80::2", "2001:db8:ff::2"
        pipe = VppPipe(self)
        pipe.add_vpp_config()
        # removed before the tables
        self.registry.register(pipe, self.logger)
        pipe.admin_up()
        names = []
        for sw_if_index, table_id, ll in ((pipe.west, 0, ll_a), (pipe.east, 1, ll_b)):
            self.vapi.sw_interface_set_table(sw_if_index, 1, table_id)
            self.vapi.sw_interface_set_flags(sw_if_index, 1)
            self.vapi.sw_interface_ip6_enable_disable(sw_if_index, 1)
            self.vapi.sw_interface_ip6_set_link_local_address(sw_if_index, ll)
            names.append(
                self.vapi.sw_interface_dump(sw_if_index=sw_if_index)[0].interface_name
            )
        # only B has a global address on the link, A borrows the one of loop0,
        # which is not on the link
        self.vapi.sw_interface_add_del_address(
            sw_if_index=pipe.east, is_add=1, prefix=f"{global_b}/64"
        )
        self.vapi.sw_interface_set_unnumbered(
            sw_if_index=self.loop0.sw_if_index,
            unnumbered_sw_if_index=pipe.west,
            is_add=1,
        )

        with self.assertRaisesRegex(CliFailedCommandError, "needs its interface"):
            self.vapi.cli(f"set bgp neighbor {ll_b} remote-as {AS_B}")

        af = (
            "address-family ipv4-unicast address-family ipv6-unicast "
            "import-policy all export-policy all"
        )
        self.cli("set bgp policy all term 10")
        self.cli("set bgp network 2001:db8:a::/48")
        self.cli("set bgp network 2001:db8:b::/48 vrf 1")
        self.cli("set bgp network 192.0.2.0/24 vrf 1")
        self.cli(f"set bgp neighbor {ll_b} remote-as {AS_B} interface {names[0]} {af}")
        self.cli(
            f"set bgp neighbor {ll_a} remote-as {AS_A} vrf 1 interface {names[1]} {af}"
        )
        self.wait_established()
        self.assertEqual(self.neighbor(0)["address"], f"{ll_b}%{names[0]}")

        # B sends its global and link-local address, A only the link-local one
        a = self.wait_for(lambda: self.routes(0).get("2001:db8:b::/48"), remark="B")
        b = self.wait_for(lambda: self.routes(1).get("2001:db8:a::/48"), remark="A")
        self.assertEqual(a["next_hop"], f"{global_b} {ll_b}")
        self.assertEqual(b["next_hop"], ll_a)

        # the FIB forwards on the link to the link-local addresses
        fib_a = self.vapi.cli("show ip6 fib table 0 2001:db8:b::/48")
        fib_b = self.vapi.cli("show ip6 fib table 1 2001:db8:a::/48")
        self.assertIn(f"{ll_b} {names[0]}", fib_a)
        self.assertIn(f"{ll_a} {names[1]}", fib_b)

        # IPv4 routes with the IPv6 next hops of RFC 8950, forwarded on the
        # link to the link-local address
        r = self.wait_for(lambda: self.routes(0).get("192.0.2.0/24"), remark="IPv4")
        self.assertEqual(r["next_hop"], f"{global_b} {ll_b}")
        fib = self.vapi.cli("show ip fib 192.0.2.0/24")
        self.assertIn(f"{ll_b} {names[0]}", fib)
        self.assertIn(f"ipv4 via :: {names[0]}", fib)

        self.cli(f"delete bgp neighbor {ll_b} interface {names[0]}")
        self.wait_for(
            lambda: "2001:db8:b::/48" not in self.routes(0), remark="the withdrawal"
        )

    def test_extended_nexthop(self):
        """IPv4 routes with IPv6 next hops, RFC 8950"""
        a6, b6 = self.loop0.local_ip6, self.loop1.local_ip6
        b4, c4 = self.loop1.local_ip4, self.loop2.local_ip4
        prefix = "192.0.2.0/24"
        pol = "import-policy all export-policy all"
        afs = "address-family ipv4-unicast address-family ipv6-unicast"
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp network {prefix}")
        self.cli(
            f"set bgp neighbor {b6} remote-as {AS_B} local-address {a6} {afs} {pol}"
        )
        self.cli(
            f"set bgp neighbor {a6} remote-as {AS_A} vrf 1 local-address {b6} {afs} {pol}"
        )
        self.wait_established()
        self.assertEqual([n["ext_nh"] for n in self.neighbors()], ["yes", "yes"])

        # the route comes with the IPv6 address of A, which the IPv4 FIB uses
        r = self.wait_for(lambda: self.routes(1).get(prefix), remark="the route")
        self.assertEqual(r["next_hop"], a6)
        self.assertNotEqual(r["best"], "unreachable")
        self.assertIn(f"via {a6}", self.vapi.cli(f"show ip fib table 1 {prefix}"))

        # an iBGP peer over IPv4 can not take the IPv6 next hop, B is the next
        # hop of the route
        self.cli(f"set bgp asn {AS_B} router-id {ID_C} vrf 2")
        self.cli(f"set bgp neighbor {c4} remote-as {AS_B} vrf 1 local-address {b4}")
        self.cli(f"set bgp neighbor {b4} remote-as {AS_B} vrf 2 local-address {c4}")
        self.wait_established()
        self.assertEqual(self.neighbor(2)["ext_nh"], "no")
        r = self.wait_for(lambda: self.routes(2).get(prefix), remark="the route at C")
        self.assertEqual(r["next_hop"], b4)

    def test_confederation(self):
        """Confederation, RFC 5065"""
        a4, b4, c4 = (i.local_ip4 for i in self.lo_interfaces)
        confed, member_a, member_c = 64512, AS_A, AS_C
        pol = "import-policy all export-policy all"
        self.cli("set bgp policy all term 10")
        # C sends its routes with LOCAL_PREF and MED, one of them NO_EXPORT
        self.cli(
            "set bgp policy to-a term 10 prefix 198.51.100.0/24 local-pref 200 "
            "med 7 add-community no-export"
        )
        self.cli("set bgp policy to-a term 20 local-pref 200 med 7")

        # A and C are member ASes of the confederation, B is outside it
        self.cli(
            f"set bgp asn {member_a} router-id {ID_A} confederation-id {confed} "
            f"confederation-peer {member_c}"
        )
        self.cli(
            f"set bgp asn {member_c} router-id {ID_C} vrf 2 confederation-id {confed} "
            f"confederation-peer {member_a}"
        )
        self.cli(f"set bgp neighbor {b4} remote-as {AS_B} local-address {a4} {pol}")
        self.cli(f"set bgp neighbor {c4} remote-as {member_c} local-address {a4}")
        self.cli(
            f"set bgp neighbor {a4} remote-as {confed} vrf 1 local-address {b4} {pol}"
        )
        self.cli(
            f"set bgp neighbor {a4} remote-as {member_a} vrf 2 local-address {c4} "
            "export-policy to-a"
        )
        self.cli("set bgp network 203.0.113.0/24 vrf 1")
        self.cli("set bgp network 192.0.2.0/24 vrf 2")
        self.cli("set bgp network 198.51.100.0/24 vrf 2")
        self.wait_established()
        types = {n["vrf"]: (n["type"], n["remote_as"]) for n in self.neighbors()}
        self.assertEqual(types[1], ("ebgp", confed))
        self.assertEqual(types[2], ("confed", member_a))

        # in the confederation the member ASes are in their segment, LOCAL_PREF,
        # MED and the next hop pass
        r = self.wait_for(lambda: self.routes(0).get("192.0.2.0/24"), remark="C at A")
        self.assertEqual(r["as_path"], f"({member_c})")
        self.assertEqual((r["local_pref"], r["med"], r["next_hop"]), (200, 7, c4))
        r = self.wait_for(lambda: self.routes(2).get("203.0.113.0/24"), remark="B at C")
        self.assertEqual(r["as_path"], f"({member_a}) {AS_B}")
        self.assertEqual(r["next_hop"], b4)
        self.assertNotEqual(r["best"], "unreachable")

        # outside it the confederation is one AS, the MED of C does not leave
        # it, and NO_EXPORT stays in it
        self.wait_for(lambda: self.routes(0).get("198.51.100.0/24"), remark="NO_EXPORT")
        r = self.wait_for(lambda: self.routes(1).get("192.0.2.0/24"), remark="C at B")
        self.assertEqual(r["as_path"], f"{confed}")
        self.assertEqual(r["med"], "-")
        self.assertNotIn("198.51.100.0/24", self.routes(1))

    def test_add_path(self):
        """More paths of a network with their identifiers, RFC 7911"""
        a, b, c = (i.local_ip4 for i in self.lo_interfaces)
        pol = "import-policy all export-policy all"
        prefix = "192.0.2.0/24"
        self.cli("set bgp policy all term 10")
        self.cli(f"set bgp asn {AS_C} router-id {ID_C} vrf 2")
        self.add_peers(f"{pol} add-path receive", f"{pol} add-path send")
        self.cli(f"set bgp neighbor {c} remote-as {AS_C} vrf 1 local-address {b} {pol}")
        self.cli(f"set bgp neighbor {b} remote-as {AS_B} vrf 2 local-address {c} {pol}")
        self.cli(f"set bgp network {prefix} vrf 1")
        self.cli(f"set bgp network {prefix} vrf 2")
        self.wait_established()

        def paths():
            rows = json.loads(self.vapi.cli("show bgp routes | json"))
            return sorted(
                (r["as_path"], r["path_id"])
                for r in rows
                if r["vrf"] == 0 and r["prefix"] == prefix
            )

        def as_paths():
            return [p[0] for p in paths()]

        # B sends its own path and the one of C, with different identifiers
        both = [f"{AS_B}", f"{AS_B} {AS_C}"]
        self.wait_for(lambda: as_paths() == both, remark="both paths")
        ids = [p[1] for p in paths()]
        self.assertNotIn("-", ids)
        self.assertNotEqual(ids[0], ids[1])

        # the withdrawal of one of them leaves the other one
        self.cli(f"delete bgp network {prefix} vrf 1")
        self.wait_for(lambda: as_paths() == [both[1]], remark="the path of C")
        self.assertEqual(paths()[0][1], ids[1])
        self.cli(f"set bgp network {prefix} vrf 1")
        self.wait_for(lambda: as_paths() == both, remark="both paths again")

        # only the best path without add-path
        self.add_peers(pol, f"{pol} add-path send")
        self.wait_for(lambda: as_paths() == [both[0]], remark="the best path")
        self.assertEqual(paths()[0][1], "-")

    def test_bfd(self):
        """BFD closes the session of a peer which is down, RFC 9384"""
        a, b = "10.10.10.1", "10.10.10.2"
        pipe = VppPipe(self)
        pipe.add_vpp_config()
        # removed before the tables
        self.registry.register(pipe, self.logger)
        pipe.admin_up()
        names = []
        for sw_if_index, table_id, addr in ((pipe.west, 0, a), (pipe.east, 1, b)):
            self.vapi.sw_interface_set_table(sw_if_index, 0, table_id)
            self.vapi.sw_interface_set_flags(sw_if_index, 1)
            self.vapi.sw_interface_add_del_address(
                sw_if_index=sw_if_index, is_add=1, prefix=f"{addr}/24"
            )
            names.append(
                self.vapi.sw_interface_dump(sw_if_index=sw_if_index)[0].interface_name
            )
        # neighbors as on ethernet, whose /32 follow the adjacencies
        self.cli(f"set ip neighbor {names[0]} {b} 02:fe:00:00:00:02")
        self.cli(f"set ip neighbor {names[1]} {a} 02:fe:00:00:00:01")

        opts = "bfd bfd-interval 100 connect-retry 1"
        self.cli(f"set bgp neighbor {b} remote-as {AS_B} {opts}")
        self.cli(f"set bgp neighbor {a} remote-as {AS_A} vrf 1 {opts}")
        self.wait_established()
        self.wait_for(
            lambda: all(n["bfd"] == "up" for n in self.neighbors()), remark="BFD up"
        )

        # the link goes down, BFD finds it long before the hold time
        self.vapi.sw_interface_set_flags(pipe.east, 0)
        self.wait_for(
            lambda: "BFD down" in self.neighbor(0)["last_error"],
            timeout=5,
            remark="BFD down",
        )
        self.assertNotEqual(self.neighbor(0)["state"], "established")

        # the session and BFD come back with the link
        self.vapi.sw_interface_set_flags(pipe.east, 1)
        self.wait_established()
        self.wait_for(
            lambda: all(n["bfd"] == "up" for n in self.neighbors()),
            remark="BFD up again",
        )

        # a peer without BFD has no session, B keeps its own
        def n_sessions():
            out = self.vapi.cli("show bfd sessions")
            return int(re.search(r"BFD sessions: (\d+)", out).group(1))

        self.assertEqual(n_sessions(), 2)
        self.cli(f"set bgp neighbor {b} remote-as {AS_B} connect-retry 1")
        self.wait_for(lambda: self.neighbor(0)["bfd"] == "-", remark="no BFD")
        self.assertEqual(self.neighbor(0)["state"], "established")
        self.assertEqual(n_sessions(), 1)

        # the BFD session of B stays down, it does not block the BGP session,
        # which comes back after its TCP connection fails
        self.wait_for(lambda: self.neighbor(1)["bfd"] == "down", remark="BFD of B down")
        self.clear_session(a)
        self.wait_for(
            lambda: self.neighbor(0)["state"] != "established", remark="session down"
        )
        self.wait_established()
        self.assertEqual(self.neighbor(1)["bfd"], "down")

    def test_interface_delete(self):
        """The interface of a session is deleted"""
        lo = self.cli("create loopback interface").strip()
        self.cli(f"set interface state {lo} up")
        self.cli(f"set interface ip table {lo} 1")
        self.cli(f"set interface ip address {lo} 10.99.0.1/32")
        VppIpRoute(
            self,
            "10.99.0.1",
            32,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=1)],
        ).add_vpp_config()
        a = self.loop0.local_ip4
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")
        # the connection which it accepts has the index of the interface
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 "
            "local-address 10.99.0.1 passive"
        )
        self.cli(f"set bgp neighbor 10.99.0.1 remote-as {AS_A} local-address {a}")
        self.wait_established()

        # what the sessions send has no route now
        self.route_to_a.remove_vpp_config()
        self.cli(f"delete loopback interface intfc {lo}")
        self.cli("set bgp network 192.0.2.0/24 vrf 1")
        self.cli("set bgp network 198.51.100.0/24")
        self.virtual_sleep(100)
        self.assertNotIn("established", [n["state"] for n in self.neighbors()])

        # TCP still closes the connections without a route, VPP does not keep
        # the table of the VRF for them
        self.cli("delete bgp")
        for _ in range(70):
            self.virtual_sleep(10)
        self.assertNotIn("10.99.0.1", self.vapi.cli("show session verbose"))

    def limits(self):
        rows = json.loads(self.vapi.cli("show bgp limits | json"))
        return {r["limit"]: r for r in rows}

    def learned(self, vrf=0):
        """the routes of the peers"""
        return sorted(p for p, r in self.routes(vrf).items() if r["from"] != "local")

    def test_limits(self):
        """Limit of the routes of all peers"""
        nets = [f"192.0.2.{i}/32" for i in range(5)]
        self.cli("set bgp limits ipv4-unicast 3")
        for n in nets:
            self.cli(f"set bgp network {n} vrf 1")
        self.add_ibgp_peers()
        self.wait_established()
        self.wait_for(
            lambda: self.limits()["ipv4-unicast"]["refused"] == 2, remark="the limit"
        )
        limit = self.limits()["ipv4-unicast"]
        self.assertEqual((limit["current"], limit["maximum"]), (3, 3))
        self.assertEqual(limit["state"], "full")
        self.assertEqual(self.neighbor(0)["refused"], 2)
        kept = self.learned()
        self.assertEqual(len(kept), 3)

        # a route which is there can change
        self.cli("set bgp policy to-a term 10 med 77")
        self.add_ibgp_peers(b="export-policy to-a")
        self.wait_for(
            lambda: [self.routes(0)[p].get("med") for p in self.learned()] == [77] * 3,
            remark="the MED",
        )

        # own routes are not limited, B refuses its copy
        self.cli("set bgp network 198.51.100.0/24")
        self.wait_for(lambda: self.neighbor(1)["refused"] == 1, remark="B")
        self.assertIn("198.51.100.0/24", self.routes(0))
        self.assertEqual(self.learned(1), [])
        self.cli("delete bgp network 198.51.100.0/24")

        # another route comes once there is room, without a new session
        msgs_in = self.neighbor(0)["msgs_in"]
        gone = kept[0]
        self.cli(f"delete bgp network {gone} vrf 1")
        self.wait_for(
            lambda: gone not in self.learned() and len(self.learned()) == 3,
            60,
            "a refused route",
        )
        self.assertGreater(self.neighbor(0)["msgs_in"], msgs_in)

        # all of them with a higher limit
        self.cli("set bgp limits ipv4-unicast 100")
        self.wait_for(lambda: len(self.learned()) == 4, remark="all routes")
        self.assertEqual(self.limits()["ipv4-unicast"]["state"], "ok")

        self.cli("delete bgp")
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")
        limit = self.limits()["ipv4-unicast"]
        self.assertEqual((limit["current"], limit["maximum"]), (0, "none"))
        self.assertEqual(limit["refused"], 0)

    def test_limits_memory(self):
        """Routes are refused while the memory is low"""
        # all routes of an UPDATE, nothing else has their attributes
        nets = [f"203.0.113.{i}/32" for i in range(5)]
        self.cli("set bgp limits min-free-memory 1000000")
        for n in nets:
            self.cli(f"set bgp network {n} vrf 1")
        self.add_ibgp_peers()
        self.wait_established()
        self.wait_for(
            lambda: self.limits()["ipv4-unicast"]["refused"] == 5, remark="refused"
        )
        self.assertEqual(self.learned(), [])
        self.cli("set bgp limits")
        self.wait_for(lambda: self.learned() == nets, remark="the routes")
        for n in nets:
            self.cli(f"delete bgp network {n} vrf 1")
        self.wait_for(lambda: self.learned() == [], remark="no routes")

        self.cli("set bgp network 192.0.2.0/24 vrf 1")
        self.wait_for(lambda: self.learned() == ["192.0.2.0/24"], remark="the route")
        self.assertEqual(self.limits()["min-free-memory"]["state"], "ok")

        # more than the heap has
        self.cli("set bgp limits min-free-memory 1000000")
        self.wait_for(
            lambda: self.limits()["min-free-memory"]["state"] == "low", remark="low"
        )
        self.cli("set bgp network 198.51.100.0/24 vrf 1")
        self.wait_for(
            lambda: self.limits()["ipv4-unicast"]["refused"] == 6, remark="refused"
        )
        self.assertEqual(self.learned(), ["192.0.2.0/24"])

        self.cli("set bgp limits")
        self.wait_for(lambda: len(self.learned()) == 2, remark="the refused route")

    def test_redistribute(self):
        """Routes of the FIB originated by BGP"""
        self.add_ibgp_peers()
        self.wait_established()
        self.cli("set bgp redistribute connected med 7")
        r = self.wait_for(lambda: self.routes(1).get("172.16.1.0/24"), remark="route")
        self.assertEqual(r["origin"], "incomplete")
        self.assertEqual(r["med"], 7)

        # the FIB is walked again for the routes which come and go
        route = VppIpRoute(
            self, "10.10.0.0", 16, [VppRoutePath(self.loop0.remote_ip4, 0xFFFFFFFF)]
        )
        route.add_vpp_config()
        self.cli("set bgp redistribute static")
        self.wait_for(lambda: "10.10.0.0/16" in self.routes(1), remark="static route")
        route.remove_vpp_config()
        self.wait_for(
            lambda: "10.10.0.0/16" not in self.routes(1), remark="static route gone"
        )

        # a network wins over a redistributed route of the same prefix
        self.cli("set bgp network 172.16.1.0/24")
        self.wait_for(
            lambda: self.routes(1)["172.16.1.0/24"]["origin"] == "igp", remark="network"
        )
        self.cli("delete bgp network 172.16.1.0/24")
        self.wait_for(
            lambda: self.routes(1)["172.16.1.0/24"]["origin"] == "incomplete",
            remark="redistributed route",
        )

        self.cli("delete bgp redistribute connected")
        self.wait_for(
            lambda: "172.16.1.0/24" not in self.routes(1), remark="withdrawal"
        )

    def test_rib_budget(self):
        """More routes than a run of the RIB handles"""
        n = 5000
        via = f"via {self.loop0.remote_ip4} {self.loop0.name}"
        self.cli(f"ip route add count {n} 10.128.0.0/32 {via}")
        self.cli("set bgp redistribute static")
        ia, ib = self.add_ibgp_peers()
        self.wait_established()

        def routes(stale=False):
            return [
                p
                for p, r in self.routes(1).items()
                if p.startswith("10.128.") and ("stale" in r) == stale
            ]

        self.wait_for(lambda: len(routes()) == n, remark=f"{n} routes")

        # the session fails, B keeps the routes as stale ones, A deletes half
        # of them meanwhile, the new connection gets the others again
        self.clear_session(ib)
        self.wait_for(
            lambda: self.neighbor(1)["state"] != "established", remark="session down"
        )
        self.assertEqual(len(routes(stale=True)), n)
        self.cli(f"ip route del count {n // 2} 10.128.0.0/32 {via}")
        self.wait_established()
        self.wait_for(
            lambda: len(routes()) == n // 2 and not routes(stale=True),
            remark="the routes after the restart",
        )

        self.cli(f"ip route del count {n // 2} 10.128.9.196/32 {via}")
        self.wait_for(lambda: not routes(), remark="withdrawals")

    @unittest.skipIf("ospf" in config.excluded_plugins, "Exclude OSPF plugin tests")
    def test_redistribute_ospf(self):
        """Routes of OSPF originated by BGP"""
        pipe = VppPipe(self)
        pipe.add_vpp_config()
        # removed before the tables
        self.registry.register(pipe, self.logger)
        pipe.admin_up()
        names = []
        for sw_if_index, table_id, addr in (
            (pipe.west, 0, "10.30.0.1"),
            (pipe.east, 2, "10.30.0.2"),
        ):
            self.vapi.sw_interface_set_table(sw_if_index, 0, table_id)
            self.vapi.sw_interface_set_flags(sw_if_index, 1)
            self.vapi.sw_interface_add_del_address(
                sw_if_index=sw_if_index, is_add=1, prefix=f"{addr}/30"
            )
            names.append(
                self.vapi.sw_interface_dump(sw_if_index=sw_if_index)[0].interface_name
            )

        # OSPF of VRF 0 learns a network of the one of VRF 2
        self.cli("set ospf router-id 10.0.0.11")
        self.cli("set ospf router-id 10.0.0.12 vrf 2")
        for name in names:
            self.cli(
                f"set ospf interface {name} area 0 network point-to-point "
                "hello-interval 1"
            )
        self.cli("set ospf external 10.20.0.0/16 vrf 2")

        self.add_ibgp_peers()
        self.wait_established()
        self.cli("set bgp redistribute ospf")
        r = self.wait_for(
            lambda: self.routes(1).get("10.20.0.0/16"), timeout=60, remark="route"
        )
        self.assertEqual(r["origin"], "incomplete")
        self.assertNotIn("10.30.0.0/30", self.routes(1))

        # the route goes away with OSPF of VRF 2
        self.cli("delete ospf vrf 2")
        self.wait_for(
            lambda: "10.20.0.0/16" not in self.routes(1),
            timeout=60,
            remark="withdrawal",
        )
        self.cli("delete bgp redistribute ospf")
        self.cli("delete ospf")

    def test_ebgp_policy(self):
        """Import and export policies of eBGP peers"""
        self.cli("set bgp network 192.0.2.0/24")
        self.cli("set bgp network 198.51.100.0/24")
        self.cli("set bgp network 203.0.113.0/24 vrf 1")
        self.cli(
            "set bgp policy out-a term 10 prefix 192.0.0.0/8 le 24 "
            "med 50 prepend 1 add-community 65001:7 add-community no-export"
        )
        self.cli("set bgp policy in-a term 10 local-pref 300")
        self.cli("set bgp policy all term 10")
        self.add_peers(
            "import-policy in-a export-policy out-a",
            "import-policy all export-policy all",
        )
        self.wait_established()

        r = self.wait_for(
            lambda: "192.0.2.0/24" in self.routes(1) and self.routes(1), remark="routes"
        )
        self.assertNotIn("198.51.100.0/24", r)
        r = r["192.0.2.0/24"]
        self.assertEqual(r["best"], "*")
        self.assertEqual(r["as_path"], f"{AS_A} {AS_A}")
        self.assertEqual(r["med"], 50)
        self.assertEqual(r["communities"], "65001:7 no-export")
        self.assertEqual(r["next_hop"], self.loop0.local_ip4)
        self.assertIn("bgp-ebgp", self.cli("show ip fib table 1 192.0.2.0/24"))

        r = self.wait_for(lambda: self.routes(0).get("203.0.113.0/24"), remark="route")
        self.assertEqual(r["best"], "*")
        self.assertEqual(r["local_pref"], 300)
        self.assertEqual(r["as_path"], f"{AS_B}")

        # a route with NO_EXPORT does not go to another eBGP peer, the
        # changed policies apply at once
        self.cli("set bgp policy in-a term 5 prefix 203.0.113.0/24 reject")
        self.wait_for(
            lambda: self.routes(0)["203.0.113.0/24"]["best"] == "rejected",
            remark="rejected route",
        )
        self.assertFalse(find_route(self, "203.0.113.0", 24, table_id=0))

        self.cli("delete bgp policy out-a")
        self.wait_for(
            lambda: "192.0.2.0/24" not in self.routes(1), remark="withdrawn route"
        )
        self.assertFalse(find_route(self, "192.0.2.0", 24, table_id=1))


@unittest.skipIf("bgp" in config.excluded_plugins, "Exclude BGP plugin tests")
class TestBGPSpeaker(VppTestCase):
    """BGP with scripted speakers Test Case

    VPP is A, its peers are hosts behind pg0 which send what VPP itself does
    not.
    """

    X, Y, Z = "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"

    cli = TestBGP.cli
    neighbors = TestBGP.neighbors
    wait_for = TestBGP.wait_for

    @classmethod
    def setUpClass(cls):
        super(TestBGPSpeaker, cls).setUpClass()
        cls.create_pg_interfaces(range(2))
        cls.pg0.generate_remote_hosts(4)
        for i in cls.pg_interfaces:
            i.admin_up()

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.admin_down()
        super(TestBGPSpeaker, cls).tearDownClass()

    def setUp(self):
        super(TestBGPSpeaker, self).setUp()
        self.pg0.config_ip4()
        self.pg0.configure_ipv4_neighbors()
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")
        self.cli("set bgp policy all term 10")

    def tearDown(self):
        self.cli("delete bgp")
        bgp_speaker.TcpPeer.reset_all(self)
        self.pg0.unconfig_ip4()
        super(TestBGPSpeaker, self).tearDown()

    @staticmethod
    def policies(args):
        """the policies which the arguments do not have take all"""
        names = ["import-policy", "export-policy"]
        return " ".join(f"{n} all" for n in names if n not in args)

    def add_speaker(self, i, asn, args="", caps=(), router_id=None, hold_time=90):
        """the host i of pg0 as an established peer"""
        s = BgpSpeaker(self, self.pg0, asn, self.pg0.remote_hosts[i], router_id)
        self.cli(
            f"set bgp neighbor {s.host.ip4} remote-as {asn} passive "
            f"{self.policies(args)} {args}"
        )
        self.assertTrue(s.start(caps, hold_time))
        self.assertEqual(self.state(s), "established")
        return s

    def state(self, s):
        return [n for n in self.neighbors() if n["address"] == s.host.ip4][0]["state"]

    def routes(self):
        rows = json.loads(self.vapi.cli("show bgp routes | json"))
        return {(r["prefix"], r["from"]): r for r in rows}

    def from_peer(self, s):
        """{prefix: route} of the peer"""
        return {p: r for (p, f), r in self.routes().items() if f == s.host.ip4}

    def test_first_as_check(self):
        """The first AS of the paths of a route server"""
        s = self.add_speaker(0, 65010)
        s.advertise([self.X], as_path=[65020])
        s.advertise([self.Y], as_path=[65010, 65020])
        self.assertEqual(list(self.from_peer(s)), [self.Y])

        # VPP asks for the routes again, and then takes them
        s.read()
        s.events.clear()
        self.cli(
            f"set bgp neighbor {s.host.ip4} remote-as 65010 passive import-policy all "
            "export-policy all first-as-check disable"
        )
        s.read()
        self.assertEqual(s.events, ["refresh"])
        s.advertise([self.X], as_path=[65020])
        self.assertEqual(sorted(self.from_peer(s)), [self.X, self.Y])

    def test_route_refresh(self):
        """Enhanced route refresh, RFC 7313"""
        self.cli(f"set bgp network {self.X}")
        s = self.add_speaker(0, 65010, caps=[(bgp_speaker.CAP_ENHANCED_RR, b"")])
        old = self.add_speaker(1, 65011)
        s.read()
        old.read()
        self.assertIn(self.X, s.routes)

        # the routes are between BoRR and EoRR only for a peer which knows them
        s.events.clear()
        old.events.clear()
        s.refresh()
        s.read()
        self.assertEqual(s.events, ["borr", f"+{self.X}", "eorr"])
        old.refresh()
        old.read()
        self.assertEqual(old.events, [f"+{self.X}"])

        # the routes which the peer does not send again go away at its EoRR
        s.advertise([self.Y, self.Z])
        self.assertEqual(sorted(self.from_peer(s)), [self.Y, self.Z])
        s.refresh(bgp_speaker.BORR)
        self.assertEqual(self.from_peer(s)[self.Y]["stale"], "stale")
        s.advertise([self.Y])
        self.assertEqual(sorted(self.from_peer(s)), [self.Y, self.Z])
        s.refresh(bgp_speaker.EORR)
        self.assertEqual(list(self.from_peer(s)), [self.Y])
        self.assertNotIn("stale", self.from_peer(s)[self.Y])

        # an EoRR without a BoRR does nothing, a long message closes the session
        s.refresh(bgp_speaker.EORR)
        self.assertEqual(list(self.from_peer(s)), [self.Y])
        s.send(s.message(bgp_speaker.ROUTE_REFRESH, b"\0\1\1\1\0"))
        s.read()
        self.assertEqual(s.notification[:2], (7, 1))

    def test_extended_messages(self):
        """Messages of more than 4096 octets, RFC 8654"""
        ext = [(bgp_speaker.CAP_EXT_MSG, b"")]
        s = self.add_speaker(0, 65010, caps=ext)
        new = self.add_speaker(1, 65011, caps=ext)
        old = self.add_speaker(2, 65012)

        # a route with 3000 communities goes only to the peer which takes it
        many = [65010 << 16 | i for i in range(3000)]
        s.advertise([self.X], communities=many)
        s.advertise([self.Y], communities=many[:10])
        for p in (new, old):
            p.read()
            p.read()
        self.assertEqual(sorted(new.routes), [self.X, self.Y])
        self.assertEqual(len(new.routes[self.X][8]), 12000)
        self.assertEqual(sorted(old.routes), [self.Y])

        # it is withdrawn when it gets too long
        s.advertise([self.Y], communities=many)
        old.read()
        self.assertEqual(old.routes, {})

        # the length of the messages of the other peer is still limited
        old.advertise([self.Z], communities=many)
        old.read()
        self.assertEqual(old.notification[:2], (1, 2))

    def llgr_caps(self, restart_time, stale_time):
        return [
            (bgp_speaker.CAP_GR, bytes([0, restart_time, 0, 1, 1, 0x80])),
            (bgp_speaker.CAP_LLGR, bytes([0, 1, 1, 0x80, 0, 0, stale_time])),
        ]

    def test_long_lived_graceful_restart(self):
        """Routes of a peer after its restart time, RFC 9494"""
        no_llgr = 0xFFFF0007
        caps = self.llgr_caps(10, 60)
        s = self.add_speaker(0, 65010, caps=caps)
        self.assertEqual(s.capabilities()[bgp_speaker.CAP_LLGR], b"")
        other = self.add_speaker(1, 65011)
        knows = self.add_speaker(2, 65012, caps=caps)
        s.advertise([self.X, self.Y])
        s.advertise([self.Z], communities=[no_llgr])
        other.advertise([self.Y], as_path=[65011, 65030, 65031])
        for p in (other, knows):
            p.read()
            self.assertIn(self.X, p.routes)

        def best(prefix):
            return [
                f
                for (p, f), r in self.routes().items()
                if p == prefix and r.get("best") == "*"
            ]

        self.assertEqual(best(self.Y), [s.host.ip4])

        # its routes stay as before in its restart time
        s.reset()
        self.virtual_sleep(3)
        self.assertEqual(sorted(self.from_peer(s)), [self.X, self.Y, self.Z])
        self.assertEqual(best(self.Y), [s.host.ip4])

        # then they are the last choice, only for peers which know what they are
        self.virtual_sleep(9)
        r = self.from_peer(s)
        self.assertEqual(sorted(r), [self.X, self.Y])
        self.assertIn("llgr-stale", r[self.X]["communities"])
        self.assertEqual(best(self.Y), [other.host.ip4])
        self.assertTrue(find_route(self, "192.0.2.0", 24))
        for p in (other, knows):
            p.read()
        self.assertNotIn(self.X, other.routes)
        self.assertIn(self.X, knows.routes)
        self.assertEqual(knows.routes[self.X][8][-4:], b"\xff\xff\x00\x06")

        # the peer comes back, what it sends again is fresh
        s = BgpSpeaker(self, self.pg0, 65010, s.host)
        self.assertTrue(s.start(caps))
        self.assertEqual(sorted(self.from_peer(s)), [self.X, self.Y])
        s.advertise([self.Y])
        s.end_of_rib()
        r = self.from_peer(s)
        self.assertEqual(list(r), [self.Y])
        self.assertNotIn("stale", r[self.Y])
        self.assertEqual(best(self.Y), [s.host.ip4])

        # and it does not, its routes go after the long-lived stale time
        s.reset()
        self.virtual_sleep(60)
        self.assertEqual(list(self.from_peer(s)), [self.Y])
        self.virtual_sleep(12)
        self.assertEqual(self.from_peer(s), {})

    def refused(self, cmd, error):
        with self.assertRaisesRegex(CliFailedCommandError, error):
            self.vapi.cli(cmd)

    def show(self, what):
        return json.loads(self.vapi.cli(f"show bgp {what} | json"))

    def best(self, prefix):
        """the peer with the best path"""
        return [
            f
            for (p, f), r in self.routes().items()
            if p == prefix and r.get("best") == "*"
        ]

    @staticmethod
    def next_hop(s, prefix):
        return str(ip_address(s.routes[prefix][3]))

    @staticmethod
    def values(s, prefix, code, size):
        """the communities of a route which VPP sent"""
        v = s.routes[prefix].get(code, b"")
        return [v[i : i + size] for i in range(0, len(v), size)]

    def test_policy_next_hop(self):
        """Policies which set the next hop"""
        a, b = (self.pg0.remote_hosts[i].ip4 for i in (0, 1))
        other = self.pg0.remote_hosts[3].ip4
        s = self.add_speaker(0, 65010)
        t = self.add_speaker(1, 65011)
        s.advertise([self.X])
        t.read()
        self.assertEqual(self.next_hop(t, self.X), self.pg0.local_ip4)

        # of an advertised route
        for nh, want in ((other, other), ("unchanged", a), ("self", None)):
            self.cli(f"set bgp policy out term 10 next-hop {nh}")
            self.cli(
                f"set bgp neighbor {b} remote-as 65011 passive import-policy all "
                "export-policy out"
            )
            t.read()
            self.assertEqual(self.next_hop(t, self.X), want or self.pg0.local_ip4)

        # of a received one, the FIB has it too
        def fib_via(addr):
            return addr in self.vapi.cli(f"show ip fib {self.X}")

        self.assertTrue(fib_via(a))
        self.cli(f"set bgp policy in term 10 next-hop {other}")
        self.cli(
            f"set bgp neighbor {a} remote-as 65010 passive import-policy in "
            "export-policy all"
        )
        self.virtual_sleep(0.5)
        self.assertEqual(self.from_peer(s)[self.X]["next_hop"], other)
        self.assertTrue(fib_via(other))
        self.assertFalse(fib_via(a))
        self.cli("set bgp policy in term 10 next-hop peer-address")
        self.virtual_sleep(0.5)
        self.assertEqual(self.from_peer(s)[self.X]["next_hop"], a)
        self.assertTrue(fib_via(a))
        self.assertFalse(fib_via(other))

        self.refused("set bgp policy in term 20 next-hop me", "not a next hop")

    def test_policy_delete_communities(self):
        """Policies which remove communities"""

        def c2(n):
            return 65010 << 16 | n

        s = self.add_speaker(0, 65010)
        ext = b"\x00\x02" + bytes([0xFD, 0xF2, 0, 0, 0])
        large = [struct.pack("!III", 65010, 1, i) for i in (1, 2)]
        extra = bgp_speaker.attr(0xC0, 16, ext + b"\1" + ext + b"\2")
        extra += bgp_speaker.attr(0xC0, 32, b"".join(large))
        s.advertise([self.X], communities=[c2(1), c2(2)], extra=extra)
        self.cli(
            "set bgp policy some term 10 delete-community 65010:1 "
            "delete-ext-community rt:65010:1 delete-large-community 65010:1:1 "
            "add-community 65001:9"
        )
        self.cli("set bgp policy none term 10 delete-communities add-community 65001:9")
        pol = "passive import-policy all export-policy"
        h = [x.ip4 for x in self.pg0.remote_hosts]
        t = self.add_speaker(1, 65011)
        self.cli(f"set bgp neighbor {h[1]} remote-as 65011 {pol} some")
        t.read()
        own = struct.pack("!I", 65001 << 16 | 9)
        self.assertEqual(
            sorted(self.values(t, self.X, 8, 4)),
            sorted([own, struct.pack("!I", c2(2))]),
        )
        self.assertEqual(self.values(t, self.X, 16, 8), [ext + b"\2"])
        self.assertEqual(self.values(t, self.X, 32, 12), [large[1]])
        self.cli(f"set bgp neighbor {h[1]} remote-as 65011 {pol} none")
        t.read()
        self.assertEqual(self.values(t, self.X, 8, 4), [own])

    def test_policy_as_path_regex(self):
        """Policies with a regular expression for the AS path"""
        s = self.add_speaker(0, 65010)
        s.advertise([self.X], as_path=[65010, 65020, 65030])
        s.advertise([self.Y], as_path=[65010, 165020])
        s.advertise([self.Z])
        for regex, want in (
            ("_65020_", [self.X]),
            ("65020", [self.X, self.Y]),
            ("^65010$", [self.Z]),
            ("_(65030|165020)$", [self.X, self.Y]),
            ("^65010 [0-9]+$", [self.Y]),
            ("^$", []),
        ):
            self.cli(f'set bgp policy in term 10 as-path-regex "{regex}"')
            self.cli("set bgp policy in term 20 reject")
            self.cli(
                f"set bgp neighbor {s.host.ip4} remote-as 65010 passive "
                "import-policy in export-policy all"
            )
            self.virtual_sleep(0.3)
            got = [p for p, r in self.from_peer(s).items() if r.get("best") == "*"]
            self.assertEqual(sorted(got), want, regex)
        self.refused(
            'set bgp policy in term 30 as-path-regex "(65"', "not a regular expression"
        )

    def test_multipath_any_as(self):
        """ECMP over paths from different ASes"""
        self.cli(f"set bgp asn {AS_A} router-id {ID_A} maximum-paths 4")
        s = self.add_speaker(0, 65010)
        t = self.add_speaker(1, 65011)
        s.advertise([self.X])
        t.advertise([self.X])

        def n_paths():
            self.virtual_sleep(0.3)
            r = find_route(self, "192.0.2.0", 24)
            self.assertTrue(r)
            fib = self.vapi.cli(f"show ip fib {self.X}")
            return sum(h.host.ip4 in fib for h in (s, t))

        self.assertEqual(n_paths(), 1)
        args = f"asn {AS_A} router-id {ID_A} maximum-paths 4"
        self.cli(f"set bgp {args} multipath-any-as")
        self.assertEqual(n_paths(), 2)
        self.cli(f"set bgp {args}")
        self.assertEqual(n_paths(), 1)

    def test_aggregate(self):
        """Aggregates"""
        g = "198.18.0.0/15"
        s = self.add_speaker(0, 65010)
        t = self.add_speaker(1, 65011)
        self.cli(f"set bgp aggregate {g}")
        s.advertise([self.X])
        t.read()
        self.assertEqual(list(t.routes), [self.X])

        # it is there with the first route in it
        s.advertise(["198.18.1.0/24", "198.19.0.0/16"])
        t.read()
        self.assertEqual(
            sorted(t.routes), ["192.0.2.0/24", g, "198.18.1.0/24", "198.19.0.0/16"]
        )
        self.assertEqual(t.as_path(g), [AS_A])
        self.assertIn(6, t.routes[g])
        self.assertEqual(t.routes[g][7], struct.pack("!I", AS_A) + bytes([10, 0, 0, 1]))
        r = self.show("aggregates")[0]
        self.assertEqual((r["prefix"], r["routes"], r["originated"]), (g, 2, "yes"))

        # packets which no route in it takes are dropped
        self.assertIn("dpo-drop", self.vapi.cli("show ip fib 198.18.2.1/32"))
        self.assertIn(s.host.ip4, self.vapi.cli("show ip fib 198.18.1.0/24"))

        # the routes in it are withdrawn, and come back
        self.cli(f"set bgp aggregate {g} summary-only")
        t.read()
        self.assertEqual(sorted(t.routes), [self.X, g])
        self.cli(f"set bgp aggregate {g}")
        t.read()
        self.assertEqual(len(t.routes), 4)

        # it goes away with the last one
        s.withdraw(["198.18.1.0/24"])
        t.read()
        self.assertIn(g, t.routes)
        s.withdraw(["198.19.0.0/16"])
        t.read()
        self.assertEqual(list(t.routes), [self.X])
        self.assertFalse(find_route(self, "198.18.0.0", 15))

        # an aggregate which is added later counts what is there
        s.advertise(["198.18.1.0/24"])
        self.cli("set bgp aggregate 198.16.0.0/14 summary-only")
        t.read()
        self.assertEqual(sorted(t.routes), [self.X, "198.16.0.0/14"])
        self.cli("delete bgp aggregate 198.16.0.0/14")
        t.read()
        self.assertEqual(sorted(t.routes), [self.X, g, "198.18.1.0/24"])
        self.refused("delete bgp aggregate 10.0.0.0/8", "not an aggregate")

    def test_dampening(self):
        """Routes which flap, RFC 2439"""
        s = self.add_speaker(0, 65010, hold_time=0)
        t = self.add_speaker(1, 65011, hold_time=0)
        inner = self.add_speaker(2, AS_A, hold_time=0)
        self.cli("set bgp dampening half-life 60 max-suppress 240")
        for _ in range(3):
            for p in (s, inner):
                p.advertise([self.X], as_path=None if p == s else [])
                p.withdraw([self.X])
        s.advertise([self.X])
        t.advertise([self.X], as_path=[65011, 65030])
        self.virtual_sleep(0.3)
        rows = self.show("dampening")
        # not the routes of iBGP peers
        self.assertEqual([(r["from"], r["flaps"]) for r in rows], [(s.host.ip4, 3)])
        self.assertEqual(rows[0]["state"], "suppressed")
        self.assertGreater(rows[0]["penalty"], 2500)
        self.assertEqual(self.from_peer(s)[self.X]["best"], "damped")
        self.assertEqual(self.best(self.X), [t.host.ip4])

        # 3000 is below 750 after two half-lives
        self.virtual_sleep(100)
        self.assertEqual(self.best(self.X), [t.host.ip4])
        self.virtual_sleep(35)
        self.assertEqual(self.best(self.X), [s.host.ip4])

        # a change of the attributes counts half, a route which is the same none
        self.cli("clear bgp dampening")
        self.assertEqual(self.show("dampening"), [])
        s.advertise([self.X])
        self.assertEqual(self.show("dampening"), [])
        for i in range(5):
            s.advertise([self.X], communities=[65010 << 16 | i])
        self.assertEqual(self.show("dampening")[0]["state"], "suppressed")
        self.cli("clear bgp dampening")
        self.virtual_sleep(0.3)
        self.assertEqual(self.best(self.X), [s.host.ip4])
        self.cli("delete bgp dampening")
        self.refused("set bgp dampening reuse 2000 suppress 1000", "reuse limit")

    def test_route_targets(self):
        """Routes between VRFs"""
        VppIpTable(self, 1).add_vpp_config()
        VppIpTable(self, 2).add_vpp_config()
        self.pg1.set_table_ip4(1)
        self.pg1.config_ip4()
        self.pg1.resolve_arp()

        def rts(*values):
            v = b"".join(struct.pack("!BBHI", 0, 2, 65010, n) for n in values)
            return bgp_speaker.attr(0xC0, 16, v)

        def rows(vrf):
            return {r["prefix"]: r for r in self.show("routes") if r["vrf"] == vrf}

        s = self.add_speaker(0, 65010)
        s.advertise([self.X], extra=rts(1))
        s.advertise([self.Y], extra=rts(2))
        self.cli("set bgp route-targets vrf 1 import rt:65010:1 export rt:65001:100")
        self.cli("set bgp route-targets vrf 2 import rt:*:100")
        self.virtual_sleep(0.3)
        self.assertEqual(list(rows(1)), [self.X])
        self.assertEqual(rows(1)[self.X]["from_vrf"], 0)
        self.assertEqual(rows(2), {})

        # the next hop is in the VRF where the route comes from
        p = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=self.pg1.remote_ip4, dst="192.0.2.1")
            / UDP(sport=1, dport=2)
        )
        rx = self.send_and_expect(self.pg1, [p], self.pg0)
        self.assertEqual(rx[0][Ether].dst, s.host.mac)

        # a network of VRF 1 has the route targets of the VRF, it is not in
        # the default one. Packets to it are looked up in VRF 1.
        net = str(ip_network(f"{self.pg1.local_ip4}/24", strict=False))
        self.cli(f"set bgp network {net} vrf 1")
        self.virtual_sleep(0.3)
        self.assertEqual(list(rows(2)), [net])
        self.assertIn("rt:65001:100", rows(2)[net]["ext_communities"])
        self.assertNotIn(net, rows(0))
        self.cli("set bgp route-targets vrf 0 import rt:65001:100")
        self.virtual_sleep(0.3)
        s.read()
        self.assertEqual(self.next_hop(s, net), self.pg0.local_ip4)
        p = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1, dport=2)
        )
        self.send_and_expect(self.pg0, [p], self.pg1)

        # the route targets of a route change
        s.advertise([self.X], extra=rts(3))
        s.advertise([self.Y], extra=rts(1, 2))
        self.virtual_sleep(0.3)
        self.assertEqual(sorted(rows(1)), sorted([self.Y, net]))
        self.assertEqual(
            [(r["vrf"], r["imported"]) for r in self.show("route-targets")],
            [(1, 1), (2, 1), (0, 1)],
        )

        # the imported routes go with the peer, and with the route targets
        self.cli(f"delete bgp neighbor {s.host.ip4}")
        self.virtual_sleep(0.3)
        self.assertEqual(list(rows(1)), [net])
        self.assertFalse(find_route(self, "198.51.100.0", 24, table_id=1))
        self.cli("delete bgp route-targets vrf 1")
        self.virtual_sleep(0.3)
        self.assertEqual(rows(2), {})
        self.refused(
            "set bgp route-targets vrf 0 export rt:65001:1", "own route targets"
        )
        self.cli("delete bgp")
        self.pg1.unconfig_ip4()
        self.pg1.set_table_ip4(0)

    def rpki_state(self, prefix, asn):
        return self.vapi.cli(f"show bgp rpki validate {prefix} origin-as {asn}").strip()

    def test_rpki_static(self):
        """RPKI states and policies, RFC 6811"""
        s = self.add_speaker(0, 65010)
        s.advertise([self.X, self.Y, self.Z])
        self.cli("set bgp rpki roa 192.0.0.0/16 origin-as 65010 max-length 24")
        self.cli("set bgp rpki roa 198.51.0.0/16 origin-as 65010")
        for prefix, asn, want in (
            ("192.0.2.0/24", 65010, "valid"),
            ("192.0.2.0/24", 65011, "invalid"),
            ("192.0.2.0/25", 65010, "invalid"),
            ("192.0.0.0/16", 65010, "valid"),
            ("192.0.0.0/15", 65010, "not-found"),
            ("192.0.2.0/24", 0, "invalid"),
            ("2001:db8::/32", 65010, "not-found"),
        ):
            self.assertEqual(self.rpki_state(prefix, asn), want, prefix)
        self.cli("set bgp rpki roa 2001:db8::/32 origin-as 65010 max-length 48")
        self.assertEqual(self.rpki_state("2001:db8:1::/48", 65010), "valid")
        self.assertEqual(self.rpki_state("2001:db8:1::/64", 65010), "invalid")

        r = self.from_peer(s)
        self.assertEqual(
            [r[p]["rpki"] for p in (self.X, self.Y, self.Z)],
            ["valid", "invalid", "not-found"],
        )

        def best():
            self.virtual_sleep(0.3)
            r = self.from_peer(s)
            return sorted(p for p in r if r[p].get("best") == "*")

        self.assertEqual(best(), [self.X, self.Y, self.Z])
        self.cli("set bgp rpki reject-invalid")
        self.assertEqual(best(), [self.X, self.Z])
        self.cli("delete bgp rpki reject-invalid")
        self.cli("set bgp policy in term 10 rpki not-found reject")
        self.cli("set bgp policy in term 20 rpki valid local-pref 200")
        self.cli("set bgp policy in term 30")
        self.cli(
            f"set bgp neighbor {s.host.ip4} remote-as 65010 passive "
            "import-policy in export-policy all"
        )
        self.assertEqual(best(), [self.X, self.Y])
        self.assertEqual(self.from_peer(s)[self.X]["local_pref"], 200)

        # the policies run again when the ROAs change
        self.cli("delete bgp rpki roa 198.51.0.0/16 origin-as 65010")
        self.assertEqual(best(), [self.X])
        self.refused("delete bgp rpki roa 198.51.0.0/16 origin-as 65010", "no such ROA")

    def test_rpki_cache(self):
        """An RTR cache, RFC 8210"""
        s = self.add_speaker(0, 65010, hold_time=0)
        s.advertise([self.X, self.Y])
        self.cli("set bgp rpki reject-invalid")

        def used():
            self.virtual_sleep(0.3)
            r = self.from_peer(s)
            return sorted(p for p in r if r[p].get("best") == "*")

        def cache_row():
            return self.show("rpki caches")[0]

        h = self.pg0.remote_hosts[3]
        cache = RtrCache(self, self.pg0, h, vrps=[("192.0.2.0", 24, 24, 65010)])
        self.cli(f"set bgp rpki cache {h.ip4} port 3323")
        self.assertTrue(cache.accept(3323))
        cache.serve()
        self.assertEqual(cache.queries, [("reset", 1)])
        self.assertEqual(used(), [self.X, self.Y])
        r = cache_row()
        self.assertEqual((r["state"], r["vrps"], r["serial"]), ("up", 1, 1))
        self.assertEqual(self.rpki_state(self.X, 65010), "valid")

        # a change, and one which takes the old VRP back
        cache.change(add=[("198.51.100.0", 24, 24, 65099)])
        cache.serve()
        self.assertEqual(cache.queries[-1], ("serial", 1))
        self.assertEqual(used(), [self.X])
        cache.change(
            add=[("192.0.2.0", 24, 24, 1)], remove=[("192.0.2.0", 24, 24, 65010)]
        )
        cache.serve()
        self.assertEqual(used(), [])
        self.assertEqual(cache_row()["vrps"], 2)

        # the cache does not know the serial any more
        cache.history.clear()
        cache.change(remove=[("198.51.100.0", 24, 24, 65099)], keep=False)
        cache.serve()
        cache.serve()
        self.assertEqual([q for q, _ in cache.queries[-2:]], ["serial", "reset"])
        self.assertEqual(used(), [self.Y])

        # the VRPs are used without the cache until they expire
        cache.reset()
        self.virtual_sleep(1)
        self.assertEqual(cache_row()["state"], "down")
        self.assertEqual(used(), [self.Y])
        self.assertTrue(cache.accept(3323, timeout=60))
        cache.serve()
        self.assertEqual(cache.queries[-1][0], "serial")
        self.assertEqual(cache_row()["state"], "up")
        cache.reset()
        self.virtual_sleep(cache.expire + 10)
        self.assertEqual(cache_row()["vrps"], 0)
        self.assertEqual(used(), [self.X, self.Y])

        # and they go with it
        self.cli(f"delete bgp rpki cache {h.ip4} port 3323")
        self.assertEqual(self.show("rpki caches"), [])

    def test_rpki_cache_version_0(self):
        """An RTR cache without version 1, and one which sends nonsense"""
        h = self.pg0.remote_hosts[3]
        cache = RtrCache(
            self, self.pg0, h, vrps=[("192.0.2.0", 24, 24, 65010)], version=0
        )
        self.cli(f"set bgp rpki cache {h.ip4} port 3323")
        self.assertTrue(cache.accept(3323))
        cache.serve()
        self.assertEqual(cache.queries, [("reset", 1)])
        self.assertTrue(cache.accept(3323, timeout=5))
        cache.serve()
        self.assertEqual(cache.queries[-1], ("reset", 0))
        r = self.show("rpki caches")[0]
        self.assertEqual((r["version"], r["vrps"]), (0, 1))

        # a length which can not be, VPP says so and closes the connection
        cache.send(struct.pack("!BBHI", 0, 4, 0, 4))
        cache.poll(0.5)
        self.assertEqual(cache.rx[:4], struct.pack("!BBH", 0, 10, 0))
        r = self.show("rpki caches")[0]
        self.assertEqual((r["state"], r["vrps"]), ("down", 1))
        self.assertIn("length", r["last_error"])

        # BGP is deleted while the cache is connected
        self.assertTrue(cache.accept(3323, timeout=60))
        self.assertEqual(self.show("rpki caches")[0]["state"], "up")

    def neighbor(self, s):
        return [n for n in self.show("neighbors") if n["address"] == s.host.ip4][0]

    def test_shutdown_message(self):
        """The text with a shutdown and a reset, RFC 9003"""
        cease = bgp_speaker.NOTIFICATION
        args = "passive import-policy all export-policy all"

        s = self.add_speaker(0, 65010)
        cmd = f"set bgp neighbor {s.host.ip4} remote-as 65010 {args}"
        self.cli(f'{cmd} shutdown shutdown-message "back at 10"')
        s.read()
        self.assertEqual(s.notification, (6, 2, b"\x0aback at 10"))
        self.refused(f"{cmd} shutdown-message {'x' * 256}", "255 octets")

        self.cli(cmd)
        s = self.add_speaker(0, 65010)
        self.cli(f"clear bgp neighbor {s.host.ip4} message reboot")
        s.read()
        self.assertEqual(s.notification, (6, 4, b"\x06reboot"))
        s = self.add_speaker(0, 65010)
        self.cli(f"clear bgp neighbor {s.host.ip4}")
        s.read()
        self.assertEqual(s.notification, (6, 4, b""))

        # the text of the peer, what can not be printed is a dot, a length
        # which is too long says nothing. The API of the CLI is ASCII.
        text = "h\u00e9 \x1b[1m\n".encode() + b"\xff\xc3"
        for data, shown in [
            (bytes([len(text)]) + text, "h\ufffd\ufffd .[1m..."),
            (b"\x09abc", ""),
            (b"", ""),
        ]:
            s = self.add_speaker(0, 65010)
            s.send(s.message(cease, b"\x06\x02" + data))
            s.read()
            n = self.neighbor(s)
            self.assertEqual(n.get("last_message", ""), shown)
            self.assertIn("shutdown", n["last_error"])

    def test_peer_routes(self):
        """The routes from and to a peer"""
        self.cli("set bgp policy in term 10 prefix 192.0.2.0/24 local-pref 200")
        self.cli("set bgp policy out term 10 med 77")
        s = self.add_speaker(0, 65010, "import-policy in")
        p = self.add_speaker(1, 65011, "export-policy out")
        s.advertise([self.X, self.Y])
        p.advertise([self.Z])
        self.virtual_sleep(0.5)

        # before the import policy, the refused one too
        r = {r["prefix"]: r for r in self.show(f"received-routes {s.host.ip4}")}
        self.assertEqual(sorted(r), [self.X, self.Y])
        self.assertEqual(r[self.X]["local_pref"], 100)
        self.assertEqual(r[self.Y]["best"], "rejected")
        self.assertEqual(self.from_peer(s)[self.X]["local_pref"], 200)
        n = self.neighbor(s)
        self.assertEqual((n["received"], n["prefixes"]), (2, 1))

        # after the export policy
        r = self.show(f"advertised-routes {p.host.ip4}")
        self.assertEqual([(x["prefix"], x["from"]) for x in r], [(self.X, s.host.ip4)])
        self.assertEqual((r[0]["med"], r[0]["as_path"]), (77, f"{AS_A} 65010"))
        self.assertEqual(r[0]["next_hop"], self.pg0.local_ip4)
        r = self.show(f"advertised-routes {s.host.ip4}")
        self.assertEqual([x["prefix"] for x in r], [self.Z])

        s.withdraw([self.X])
        self.virtual_sleep(0.5)
        self.assertEqual(self.show(f"advertised-routes {p.host.ip4}"), [])
        s.reset()
        self.virtual_sleep(0.5)
        self.assertEqual(self.show(f"advertised-routes {s.host.ip4}"), [])
        self.refused("show bgp received-routes 192.0.2.99", "no such peer")

    def stats(self):
        # the value of a gauge is read with the directory
        self.statistics.connect()
        self.statistics.refresh()
        names = self.statistics.ls(["^/bgp/"])
        return self.statistics.dump(names)

    def test_stats(self):
        """The counters in the stats segment"""
        s = self.add_speaker(0, 65010, "maximum-prefix 100")
        s.advertise([self.X, self.Y])
        self.virtual_sleep(6)
        v = self.stats()
        self.assertEqual(v["/bgp/neighbors-established"], 1)
        self.assertEqual(v["/bgp/ipv4-unicast/routes"], 2)
        self.assertEqual(v["/bgp/low-memory"], 0)
        self.assertGreater(v["/bgp/free-memory"], 0)
        p = f"/bgp/neighbors/0/{s.host.ip4}"
        self.assertEqual(v[f"{p}/established"], 1)
        self.assertEqual(v[f"{p}/routes-received"], 2)
        self.assertEqual(v[f"{p}/routes-accepted"], 2)
        self.assertEqual(v[f"{p}/updates-received"], 1)
        self.assertGreater(v[f"{p}/messages-sent"], 1)

        s.withdraw([self.X])
        self.virtual_sleep(6)
        self.assertEqual(self.stats()[f"{p}/routes-accepted"], 1)

        # they go with the peer, and with BGP
        self.cli(f"delete bgp neighbor {s.host.ip4}")
        self.virtual_sleep(6)
        v = self.stats()
        self.assertEqual([n for n in v if "/neighbors/" in n], [])
        self.assertEqual(v["/bgp/neighbors-configured"], 0)
        self.cli("delete bgp")
        self.assertEqual(self.stats(), {})

    CONFIG = [
        "set bgp asn 65001 router-id 10.0.0.1 maximum-paths 4 multipath-any-as "
        "cluster-id 1.2.3.4 restart-time 60 stale-time 100 confederation-id 65500 "
        "confederation-peer 65501 confederation-peer 65502",
        "set bgp asn 65002 router-id 10.0.0.2 vrf 7",
        "set bgp limits ipv4-unicast 1000 ipv6-unicast 2000 l2vpn-evpn 3000 "
        "routes-per-vni 400 tunnels 50 min-free-memory 16",
        "set bgp dampening half-life 600 reuse 700 suppress 1500 max-suppress 1200",
        "set bgp rpki cache 10.9.9.9 port 3323 vrf 7 local-address 10.9.9.1 "
        "refresh 100 retry 50 expire 1000",
        "set bgp bmp 10.9.9.8 port 5000 retry 10",
        "set bgp rpki roa 192.0.2.0/24 origin-as 65010 max-length 28",
        "set bgp rpki roa 2001:db8::/32 origin-as 65010",
        "set bgp rpki reject-invalid",
        'set bgp policy "all" term 10',
        'set bgp policy "in" term 10 prefix 192.0.2.0/24 prefix 10.0.0.0/8 ge 24 le 28 '
        "community 65001:1 ext-community rt:65001:2 large-community 1:2:3 "
        'as-path-contains 65010 as-path-regex "^65010 .*" rpki valid local-pref 200 '
        "med 0 prepend 2 add-community 65001:5 add-ext-community soo:65001:6 "
        "add-large-community 4:5:6 delete-community 65001:7 "
        "delete-ext-community rt:65001:8 delete-large-community 7:8:9 next-hop self",
        'set bgp policy "in" term 20 community no-export reject',
        'set bgp policy "in" term 30 delete-communities next-hop 10.0.0.9',
        'set bgp peer-group "leafs" remote-as 65010 description "all leafs" '
        "hold-time 30 passive shutdown "
        'shutdown-message "to be done" address-family ipv4-unicast '
        'address-family l2vpn-evpn import-policy "in"',
        'set bgp listen-range 10.1.0.0/16 peer-group "leafs" vrf 7 limit 5',
        "set bgp network 192.0.2.0/24",
        "set bgp network 2001:db8::/32 vrf 7",
        "set bgp aggregate 192.0.0.0/16 summary-only",
        "set bgp redistribute connected address-family ipv4-unicast vrf 7 med 0",
        "set bgp redistribute static address-family ipv6-unicast",
        "set bgp route-targets vrf 7 import rt:65001:1 import rt:65001:2 "
        "export rt:65001:3",
        "set bgp evpn duplicate-macs max-moves 3 time 60",
        'set bgp evpn rt-set "dc" import-rt rt:65001:9 export-rt rt:65001:9',
        "set bgp evpn vni 100 bridge-domain 10 local-address 10.0.0.1 "
        'rd 65001:100 import-rt rt:65001:100 export-rt rt:65001:101 rt-set "dc" '
        "arp-suppress",
        "set bgp evpn route vni 100 mac 02:00:00:00:00:01 ip 10.5.0.1 static",
        'set bgp neighbor 10.2.0.1 peer-group "leafs"',
        "set bgp neighbor 10.2.0.2 remote-as 65011 vrf 7 local-address 10.2.0.9 "
        "keepalive 5 connect-retry 9 ttl-security 2 maximum-prefix 10 "
        "maximum-prefix-restart 60 passive graceful-restart disable add-path both bfd "
        "bfd-interval 200 bfd-multiplier 4 next-hop-self local-as 65012 dual-as "
        "prepend-inbound allowas-in 2 allowas-out first-as-check disable "
        'remove-private-as all advertisement-interval 5 export-policy "all"',
    ]

    def config(self):
        return self.vapi.cli("show bgp config").strip().split("\n")

    def test_show_config(self):
        """The configuration as commands"""
        table = VppIpTable(self, 7)
        table.add_vpp_config()
        table6 = VppIpTable(self, 7, is_ip6=1)
        table6.add_vpp_config()
        self.cli("delete bgp")
        self.assertEqual(self.vapi.cli("show bgp config"), "")

        # all of it comes back as it was given, and makes the same again
        for cmd in self.CONFIG:
            self.cli(cmd)
        config = self.config()
        self.assertEqual(sorted(config), sorted(self.CONFIG))
        self.cli("delete bgp")
        for cmd in config:
            self.cli(cmd)
        self.assertEqual(sorted(self.config()), sorted(config))

        # a secret is not shown, and its command does nothing by itself
        self.cli(
            "set bgp neighbor 10.2.0.3 remote-as 65013 passive "
            "key algorithm hmac-sha-1-96 send-id 1 recv-id 2 secret s3cret"
        )
        config = self.config()
        self.assertNotIn("s3cret", "\n".join(config))
        key = [c for c in config if c.startswith("# set bgp neighbor 10.2.0.3")]
        self.assertEqual(len(key), 1)
        self.assertIn("send-id 1 recv-id 2 secret <hidden>", key[0])

        self.cli("delete bgp")
        table.remove_vpp_config()
        table6.remove_vpp_config()
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")

    @staticmethod
    def item(kind, *value, **kwargs):
        """an item of an API message, an extended community is rt:<asn>:<n>"""
        value = list(value) + [0] * (3 - len(value))
        return dict(
            type=VppEnum.vl_api_bgp_item_type_t[f"BGP_API_ITEM_{kind}"].value,
            value=value,
            **kwargs,
        )

    @classmethod
    def rt(cls, kind, asn, n, subtype=2):
        return cls.item(kind, subtype << 16 | asn, n)

    def api_config(self):
        """what CONFIG has, by the API"""
        v, item, rt = self.vapi, self.item, self.rt
        N = VppEnum.vl_api_bgp_neighbor_flags_t
        v.bgp_speaker_set(
            asn=65001,
            router_id="10.0.0.1",
            maximum_paths=4,
            multipath_any_as=True,
            cluster_id="1.2.3.4",
            restart_time=60,
            stale_time=100,
            confederation_id=65500,
            n_confederation_peers=2,
            confederation_peers=[65501, 65502],
        )
        v.bgp_speaker_set(table_id=7, asn=65002, router_id="10.0.0.2")
        v.bgp_limits_set(
            max_routes=[1000, 2000, 3000],
            max_routes_per_vni=400,
            max_tunnels=50,
            min_free_memory=16,
        )
        v.bgp_dampening_set(
            enable=True, half_life=600, reuse=700, suppress=1500, max_suppress=1200
        )
        v.bgp_rpki_cache_add_del(
            is_add=True,
            table_id=7,
            address="10.9.9.9",
            port=3323,
            local_address="10.9.9.1",
            refresh=100,
            retry=50,
            expire=1000,
        )
        v.bgp_bmp_station_add_del(is_add=True, address="10.9.9.8", port=5000, retry=10)
        v.bgp_rpki_roa_add_del(
            is_add=True, prefix="192.0.2.0/24", origin_as=65010, max_length=28
        )
        v.bgp_rpki_roa_add_del(is_add=True, prefix="2001:db8::/32", origin_as=65010)
        v.bgp_rpki_reject_invalid_set(enable=True)
        v.bgp_policy_term_set(name="all", term=10)
        items = [
            item("PREFIX", prefix="192.0.2.0/24"),
            item("PREFIX", prefix="10.0.0.0/8"),
            item("COMMUNITY", 65001 << 16 | 1),
            rt("EXT_COMMUNITY", 65001, 2),
            item("LARGE_COMMUNITY", 1, 2, 3),
            item("ADD_COMMUNITY", 65001 << 16 | 5),
            rt("ADD_EXT_COMMUNITY", 65001, 6, subtype=3),
            item("ADD_LARGE_COMMUNITY", 4, 5, 6),
            item("DELETE_COMMUNITY", 65001 << 16 | 7),
            rt("DELETE_EXT_COMMUNITY", 65001, 8),
            item("DELETE_LARGE_COMMUNITY", 7, 8, 9),
        ]
        v.bgp_policy_term_set(
            name="in",
            term=10,
            ge=24,
            le=28,
            as_path_contains=65010,
            as_path_regex="^65010 .*",
            has_rpki=True,
            rpki=VppEnum.vl_api_bgp_rpki_state_t.BGP_API_RPKI_VALID,
            has_local_pref=True,
            local_pref=200,
            has_med=True,
            prepend=2,
            next_hop="self",
            n_items=len(items),
            items=items,
        )
        items = [item("COMMUNITY", 0xFFFFFF01)]
        v.bgp_policy_term_set(name="in", term=20, reject=True, n_items=1, items=items)
        v.bgp_policy_term_set(
            name="in", term=30, delete_all_communities=True, next_hop="10.0.0.9"
        )
        v.bgp_peer_group_set(
            name="leafs",
            options=dict(
                remote_as=65010,
                description="all leafs",
                hold_time=30,
                flags=N.BGP_API_NEIGHBOR_PASSIVE | N.BGP_API_NEIGHBOR_SHUTDOWN,
                shutdown_message="to be done",
                families=1 | 4,
                import_policy="in",
            ),
        )
        v.bgp_listen_range_add_del(
            is_add=True, table_id=7, prefix="10.1.0.0/16", peer_group="leafs", limit=5
        )
        v.bgp_network_add_del(is_add=True, prefix="192.0.2.0/24")
        v.bgp_network_add_del(is_add=True, table_id=7, prefix="2001:db8::/32")
        v.bgp_aggregate_add_del(is_add=True, prefix="192.0.0.0/16", summary_only=True)
        v.bgp_redistribute_add_del(
            is_add=True, table_id=7, family=0, source=0, has_med=True, med=0
        )
        v.bgp_redistribute_add_del(is_add=True, family=1, source=1)
        items = [
            rt("IMPORT_RT", 65001, 1),
            rt("IMPORT_RT", 65001, 2),
            rt("EXPORT_RT", 65001, 3),
        ]
        v.bgp_route_targets_set(table_id=7, n_items=3, items=items)
        v.bgp_evpn_duplicate_macs_set(enable=True, max_moves=3, time=60)
        items = [rt("IMPORT_RT", 65001, 9), rt("EXPORT_RT", 65001, 9)]
        v.bgp_evpn_rt_set_set(name="dc", n_items=2, items=items)
        items = [
            rt("IMPORT_RT", 65001, 100),
            rt("EXPORT_RT", 65001, 101),
            item("RT_SET", name="dc"),
        ]
        v.bgp_evpn_vni_set(
            vni=100,
            bd_id=10,
            local_address="10.0.0.1",
            has_rd=True,
            rd=struct.pack("!HHI", 0, 65001, 100),
            arp_suppress=True,
            n_items=3,
            items=items,
        )
        v.bgp_evpn_route_add_del(
            is_add=True,
            vni=100,
            mac="02:00:00:00:00:01",
            has_ip=True,
            ip="10.5.0.1",
            is_static=True,
        )
        v.bgp_neighbor_set(address="10.2.0.1", peer_group="leafs")
        v.bgp_neighbor_set(
            address="10.2.0.2",
            table_id=7,
            options=dict(
                remote_as=65011,
                local_address="10.2.0.9",
                keepalive=5,
                connect_retry=9,
                ttl_security=2,
                maximum_prefix=10,
                maximum_prefix_restart=60,
                flags=N.BGP_API_NEIGHBOR_PASSIVE
                | N.BGP_API_NEIGHBOR_NO_GRACEFUL_RESTART
                | N.BGP_API_NEIGHBOR_BFD
                | N.BGP_API_NEIGHBOR_NEXT_HOP_SELF
                | N.BGP_API_NEIGHBOR_LOCAL_AS_DUAL
                | N.BGP_API_NEIGHBOR_LOCAL_AS_PREPEND_INBOUND
                | N.BGP_API_NEIGHBOR_ALLOWAS_OUT
                | N.BGP_API_NEIGHBOR_NO_FIRST_AS_CHECK,
                add_path=3,
                bfd_interval=200,
                bfd_multiplier=4,
                local_as=65012,
                allowas_in=2,
                remove_private_as=2,
                advertisement_interval=5,
                export_policy="all",
            ),
        )

    def api_refused(self, call, error, retval=None, **kwargs):
        """the API refuses the message and tells why"""
        with self.vapi.assert_negative_api_retval():
            r = call(**kwargs)
        if retval is not None:
            self.assertEqual(r.retval, retval)
        if error:
            self.assertRegex(self.vapi.bgp_get_last_error().error, error)

    def test_api_config(self):
        """The configuration by the API"""
        NO_ENTRY, INVALID, DISABLED = -6, -7, -30
        v = self.vapi
        tables = [VppIpTable(self, 7, is_ip6=i) for i in (0, 1)]
        for t in tables:
            t.add_vpp_config()
        v.bgp_speaker_del()
        self.api_refused(
            v.bgp_neighbor_set, "not enabled", DISABLED, address="10.2.0.1"
        )

        self.api_config()
        dump = v.bgp_config_dump()
        self.assertEqual(sorted(c.command for c in dump), sorted(self.CONFIG))
        self.assertFalse(any(c.is_comment for c in dump))

        # what the neighbors have, with the settings of the group
        n = {str(n.address): n for n in v.bgp_neighbor_dump()}
        a, b = n["10.2.0.1"], n["10.2.0.2"]
        self.assertEqual((a.peer_group, a.options.remote_as), ("leafs", 65010))
        self.assertEqual((a.options.hold_time, a.options.families), (30, 5))
        self.assertEqual(a.options.shutdown_message, "to be done")
        self.assertEqual((b.table_id, b.options.remove_private_as), (7, 2))
        self.assertEqual(str(b.options.local_address), "10.2.0.9")
        # the process looks at the memory
        self.virtual_sleep(0.2)
        r = v.bgp_limits_get()
        self.assertEqual(r.max_routes, [1000, 2000, 3000])
        self.assertEqual(r.min_free_memory, 16 << 20)
        self.assertGreater(r.free_memory, 0)
        r = v.bgp_rpki_cache_dump()[0]
        self.assertEqual((str(r.address), r.port, r.is_up), ("10.9.9.9", 3323, False))
        r = v.bgp_bmp_station_dump()[0]
        self.assertEqual((str(r.address), r.port, r.is_up), ("10.9.9.8", 5000, False))
        r = v.bgp_evpn_vni_dump()[0]
        self.assertEqual((r.vni, r.bd_id, r.is_up, r.is_l3), (100, 10, False, False))
        for origin, state in [(65010, 1), (65011, 2)]:
            r = v.bgp_rpki_validate(prefix="192.0.2.0/28", origin_as=origin)
            self.assertEqual(r.state, state)

        # a key is not shown
        key = dict(algorithm=0, send_id=1, recv_id=2, secret_len=6, secret=b"s3cret")
        v.bgp_neighbor_set(
            address="10.2.0.3",
            options=dict(remote_as=65013, flags=1),
            n_keys=1,
            keys=[key],
        )
        c = [c for c in v.bgp_config_dump() if c.is_comment]
        self.assertEqual(len(c), 1)
        self.assertIn("recv-id 2 secret <hidden>", c[0].command)
        self.assertNotIn("s3cret", c[0].command)

        # what is refused
        bad = self.api_refused
        bad(
            v.bgp_neighbor_set,
            "peer group",
            INVALID,
            address="10.2.0.4",
            peer_group="x",
        )
        bad(
            v.bgp_neighbor_set,
            "interface",
            INVALID,
            address="fe80::1",
            sw_if_index=1234,
            options=dict(remote_as=1),
        )
        bad(v.bgp_neighbor_del, "not found", NO_ENTRY, address="10.2.0.4")
        bad(v.bgp_neighbor_clear, "not found", NO_ENTRY, address="10.2.0.4")
        bad(v.bgp_peer_group_del, None, INVALID, name="leafs")
        bad(v.bgp_peer_group_del, None, NO_ENTRY, name="x")
        bad(v.bgp_evpn_rt_set_set, None, INVALID, name="dc")
        bad(v.bgp_evpn_rt_set_set, None, NO_ENTRY, name="x")
        bad(
            v.bgp_network_add_del,
            "prefix",
            INVALID,
            is_add=True,
            prefix=dict(address=dict(af=0, un=dict(ip4=b"\x0a\0\0\0")), len=33),
        )
        bad(v.bgp_redistribute_add_del, "family", INVALID, is_add=True, family=2)
        one = [self.item("RT_SET", name="dc")]
        bad(v.bgp_route_targets_set, "no meaning", INVALID, n_items=1, items=one)
        one = [self.item("IMPORT_RT", 1, 1)]
        bad(v.bgp_route_targets_set, "route target", INVALID, n_items=1, items=one)
        bad(v.bgp_policy_term_set, "no name", INVALID, term=1)
        bad(v.bgp_policy_term_set, None, INVALID, name="x", as_path_regex="(")
        bad(v.bgp_policy_del, None, NO_ENTRY, name="x", term=0xFFFFFFFF)
        bad(v.bgp_evpn_vni_set, "VNI", INVALID, vni=0)
        bad(v.bgp_evpn_segment_del, None, NO_ENTRY, sw_if_index=1)
        bad(v.bgp_speaker_set, "ASN", INVALID, asn=0, router_id="1.1.1.1")

        # and back to nothing
        v.bgp_neighbor_del(address="10.2.0.3")
        v.bgp_neighbor_del(address="10.2.0.2", table_id=7)
        v.bgp_neighbor_del(address="10.2.0.1")
        v.bgp_listen_range_add_del(table_id=7, prefix="10.1.0.0/16")
        v.bgp_peer_group_del(name="leafs")
        v.bgp_network_add_del(prefix="192.0.2.0/24")
        v.bgp_network_add_del(table_id=7, prefix="2001:db8::/32")
        v.bgp_aggregate_add_del(prefix="192.0.0.0/16")
        v.bgp_redistribute_add_del(table_id=7, family=0, source=0)
        v.bgp_redistribute_add_del(family=1, source=1)
        v.bgp_route_targets_set(table_id=7)
        v.bgp_evpn_route_add_del(
            vni=100, mac="02:00:00:00:00:01", has_ip=True, ip="10.5.0.1"
        )
        v.bgp_evpn_vni_del(vni=100)
        v.bgp_evpn_rt_set_set(name="dc")
        v.bgp_evpn_duplicate_macs_set(enable=True)
        v.bgp_policy_del(name="in", term=20)
        v.bgp_policy_del(name="in", term=0xFFFFFFFF)
        v.bgp_policy_del(name="all", term=0xFFFFFFFF)
        v.bgp_dampening_set(enable=False)
        v.bgp_rpki_cache_add_del(table_id=7, address="10.9.9.9", port=3323)
        v.bgp_bmp_station_add_del(address="10.9.9.8", port=5000)
        v.bgp_rpki_roa_add_del(prefix="192.0.2.0/24", origin_as=65010, max_length=28)
        v.bgp_rpki_roa_add_del(prefix="2001:db8::/32", origin_as=65010)
        v.bgp_rpki_reject_invalid_set(enable=False)
        v.bgp_speaker_del(table_id=7)
        config = [c.command for c in v.bgp_config_dump()]
        self.assertEqual(sorted(config), sorted([self.CONFIG[0], self.CONFIG[2]]))

        v.bgp_speaker_del()
        for t in tables:
            t.remove_vpp_config()
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")

    def api_routes(self, view, **kwargs):
        """all routes of the view, in as many parts as VPP makes of them"""
        view = VppEnum.vl_api_bgp_route_view_t[f"BGP_API_ROUTE_VIEW_{view}"]
        kwargs.setdefault("all_families", True)
        r = self.vapi.vpp.details_iter(
            self.vapi.papi.bgp_route_get, view=view, **kwargs
        )
        return list(r)

    def test_api_routes(self):
        """The routes by the API"""
        F = VppEnum.vl_api_bgp_route_flags_t
        self.cli("set bgp policy in term 10 prefix 192.0.2.0/24 local-pref 200")
        self.assertEqual(self.api_routes("ALL"), [])
        s = self.add_speaker(0, 65010, "import-policy in")
        p = self.add_speaker(1, 65011)
        s.advertise(
            [self.X, self.Y], as_path=[65010, 65020], communities=[65010 << 16 | 1]
        )
        self.cli(f"set bgp network {self.Z}")
        self.virtual_sleep(0.5)

        r = {str(r.prefix): r for r in self.api_routes("ALL")}
        self.assertEqual(sorted(r), [self.X, self.Y, self.Z])
        x = r[self.X]
        self.assertEqual(x.flags, F.BGP_API_ROUTE_BEST | F.BGP_API_ROUTE_HAS_LOCAL_PREF)
        self.assertEqual((x.local_pref, x.nlri), (200, self.X))
        self.assertEqual(str(x.neighbor), s.host.ip4)
        self.assertEqual(str(x.next_hop), s.host.ip4)
        items = [(i.type.value, i.value) for i in x.items]
        self.assertEqual(
            items,
            [(13, [65010, 2, 0]), (13, [65020, 2, 0]), (0, [65010 << 16 | 1, 0, 0])],
        )
        self.assertTrue(r[self.Y].flags & F.BGP_API_ROUTE_REJECTED)
        self.assertTrue(r[self.Z].flags & F.BGP_API_ROUTE_LOCAL)

        def prefixes(view, **kwargs):
            return sorted(str(r.prefix) for r in self.api_routes(view, **kwargs))

        self.assertEqual(prefixes("BEST"), [self.X, self.Z])
        self.assertEqual(prefixes("BEST", all_tables=True), [self.X, self.Z])
        self.assertEqual(prefixes("BEST", table_id=1), [])
        self.assertEqual(prefixes("BEST", all_families=False, family=1), [])
        r = self.api_routes("RECEIVED", neighbor=s.host.ip4)
        self.assertEqual(sorted(str(x.prefix) for x in r), [self.X, self.Y])
        self.assertFalse(any(x.flags & F.BGP_API_ROUTE_HAS_LOCAL_PREF for x in r))
        r = self.api_routes("ADVERTISED", neighbor=p.host.ip4)
        self.assertEqual(sorted(str(x.prefix) for x in r), [self.X, self.Z])
        x = [x for x in r if str(x.prefix) == self.X][0]
        self.assertEqual([i.value[0] for i in x.items][:3], [AS_A, 65010, 65020])
        self.assertEqual(str(x.next_hop), self.pg0.local_ip4)

        # more than one reply has them, each once
        nets = [f"10.{i >> 8}.{i & 255}.0/24" for i in range(3000)]
        for i in range(0, len(nets), 300):
            p.advertise(nets[i : i + 300])
        self.virtual_sleep(1)
        got = [str(r.prefix) for r in self.api_routes("RECEIVED", neighbor=p.host.ip4)]
        self.assertEqual(len(got), len(nets))
        self.assertEqual(set(got), set(nets))

    def test_api_events(self):
        """The events of the API"""
        self.vapi.want_bgp_events(enable_disable=1, pid=1234)

        def event(name):
            for _ in range(20):
                self.virtual_sleep(0.1)
                for e in self.vapi.collect_events():
                    if type(e).__name__ == name:
                        return e
            self.fail(f"no {name}")

        s = self.add_speaker(0, 65010)
        e = event("bgp_neighbor_event")
        self.assertEqual((str(e.address), e.is_up), (s.host.ip4, True))
        self.assertEqual((e.pid, e.remote_as, e.error_code), (1234, 65010, 0))
        s.send(s.message(bgp_speaker.NOTIFICATION, b"\x06\x02\x03bye"))
        e = event("bgp_neighbor_event")
        self.assertEqual((e.is_up, e.error_code, e.error_subcode), (False, 6, 2))
        self.assertEqual((e.error_sent, e.message), (False, "bye"))
        s = self.add_speaker(0, 65010)
        event("bgp_neighbor_event")
        self.vapi.bgp_neighbor_clear(address=s.host.ip4, message="later")
        e = event("bgp_neighbor_event")
        self.assertEqual((e.error_code, e.error_subcode, e.error_sent), (6, 4, True))
        s.read()
        self.assertEqual(s.notification, (6, 4, b"\x05later"))

        self.cli("set bgp limits ipv4-unicast 1")
        s = self.add_speaker(0, 65010)
        s.advertise([self.X, self.Y])
        e = event("bgp_route_refused_event")
        self.assertEqual((e.nlri, e.n_refused), (self.Y, 1))
        self.assertIn("maximum", e.reason)

        self.vapi.want_bgp_events(enable_disable=0)
        s.reset()
        self.virtual_sleep(0.5)
        self.assertEqual(self.vapi.collect_events(), [])
        self.api_refused(self.vapi.want_bgp_events, None, enable_disable=0)

    def test_bmp(self):
        """A BMP station, RFC 7854"""
        B = BmpStation
        s = self.add_speaker(0, 65010, hold_time=0, router_id="10.1.1.1")
        s.advertise([self.X], communities=[65010 << 16 | 1])
        h = self.pg0.remote_hosts[3]
        station = BmpStation(self, self.pg0, h)
        self.cli(f"set bgp bmp {h.ip4} port 5000")
        self.assertTrue(station.accept(5000))

        # who VPP is, the session with both OPENs, the routes, and their end
        msgs = station.read()
        self.assertEqual([m["kind"] for m in msgs], [B.INIT, B.UP, B.ROUTES, B.ROUTES])
        self.assertIn(b"\0\x02\0\x08" + ID_A.encode(), msgs[0]["body"])
        up = msgs[1]
        self.assertEqual((up["type"], up["flags"]), (0, 0))
        self.assertEqual(
            (up["peer"], up["asn"], up["id"]), (s.host.ip4, 65010, "10.1.1.1")
        )
        body = up["body"]
        self.assertEqual(
            body[12:16], bytes(int(x) for x in self.pg0.local_ip4.split("."))
        )
        self.assertEqual(struct.unpack("!H", body[16:18])[0], 179)
        n = struct.unpack("!H", body[36:38])[0]
        self.assertEqual(body[39 : 20 + n], s.open)
        self.assertEqual(body[20 + n + 18], bgp_speaker.OPEN)

        def update(m):
            p = BgpSpeaker(self, self.pg0, 1)
            p._update(m["body"][19:])
            return p

        p = update(msgs[2])
        self.assertEqual(p.events, [f"+{self.X}"])
        self.assertEqual(p.as_path(self.X), [65010])
        self.assertEqual(p.routes[self.X][8], struct.pack("!HH", 65010, 1))
        self.assertEqual(update(msgs[3]).events, ["eor"])

        # what the peer sends from now on, also what the policy refuses
        self.cli("set bgp policy all term 5 prefix 198.51.100.0/24 reject")
        s.advertise([self.Y])
        s.withdraw([self.X])
        msgs = station.read()
        self.assertEqual([m["kind"] for m in msgs], [B.ROUTES] * 2)
        self.assertEqual(update(msgs[0]).events, [f"+{self.Y}"])
        self.assertEqual(update(msgs[1]).events, [f"-{self.X}"])

        # the number of the routes, of all and of IPv4 unicast
        self.virtual_sleep(61)
        m = station.read()[0]
        self.assertEqual(m["kind"], B.STATS)
        self.assertEqual(
            m["body"],
            struct.pack("!IHHQHHHBQ", 2, 7, 8, 1, 9, 11, 1, 1, 1),
        )

        # a session goes down: the NOTIFICATION of the peer, of VPP, neither
        def down():
            m = [m for m in station.read() if m["kind"] == B.DOWN]
            self.assertEqual(len(m), 1)
            return m[0]["body"][0], m[0]["body"][1:]

        s.send(s.message(bgp_speaker.NOTIFICATION, b"\x06\x04"))
        self.assertEqual(down(), (3, s.message(bgp_speaker.NOTIFICATION, b"\x06\x04")))
        s = self.add_speaker(0, 65010)
        self.assertEqual([m["kind"] for m in station.read()][0], B.UP)
        self.cli(f"clear bgp neighbor {s.host.ip4}")
        self.assertEqual(down(), (1, s.message(bgp_speaker.NOTIFICATION, b"\x06\x04")))
        s = self.add_speaker(0, 65010)
        s.reset()
        self.assertEqual(down(), (4, b""))
        row = self.show("bmp")[0]
        self.assertEqual((row["state"], row["peer-up"], row["peer-down"]), ("up", 3, 3))

        # VPP connects again, and says when it is over
        station.reset()
        self.virtual_sleep(1)
        self.assertEqual(self.show("bmp")[0]["state"], "down")
        self.assertTrue(station.accept(5000, timeout=60))
        self.assertEqual([m["kind"] for m in station.read()], [B.INIT])
        self.cli(f"delete bgp bmp {h.ip4} port 5000")
        self.assertEqual(
            [(m["kind"], m["body"]) for m in station.read()],
            [(B.TERM, b"\0\x01\0\x02\0\0")],
        )
        self.assertEqual(self.show("bmp"), [])

    def test_bmp_slow_station(self):
        """A BMP station with many routes, which waits before it reads"""
        s = self.add_speaker(0, 65010, hold_time=0)
        n = 3000
        nets = [f"10.{i >> 8}.{i & 255}.0/24" for i in range(n)]
        for i in range(0, n, 300):
            s.advertise(nets[i : i + 300], communities=[65010 << 16 | i])
        h = self.pg0.remote_hosts[3]
        station = BmpStation(self, self.pg0, h)
        self.cli(f"set bgp bmp {h.ip4} port 5001")
        self.assertTrue(station.accept(5001))
        self.virtual_sleep(2)
        got = set()
        for _ in range(100):
            for m in station.read():
                if m["kind"] == BmpStation.ROUTES:
                    p = BgpSpeaker(self, self.pg0, 1)
                    p._update(m["body"][19:])
                    got |= set(p.routes)
                    if p.events == ["eor"]:
                        break
            else:
                continue
            break
        self.assertEqual(got, set(nets))


@unittest.skipIf("bgp" in config.excluded_plugins, "Exclude BGP plugin tests")
class TestBGPYamlConfig(VppYamlTestCase):
    """the bgp keys of the router section of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return f"""
interfaces:
  lo0: {{ type: loopback, state: up, ip4: {{ address: 172.16.1.1/24 }} }}
  lo1:
    type: loopback
    state: up
    vrf: blue
    ip4: {{ address: 172.16.2.1/24 }}
router:
  vrfs:
    blue:
      table-id: 1
      ip4:
        static:
          172.16.1.1/32: {{ lookup-vrf: default }}
        bgp:
          networks: [203.0.113.0/24]
          redistribute:
            connected: {{ med: 9 }}
  ip4:
    static:
      172.16.2.1/32: {{ lookup-vrf: blue }}
    bgp:
      networks: [192.0.2.0/24, 198.51.100.0/24]
      aggregates:
        - {{ prefix: 203.0.112.0/22, summary-only: true }}
  bgp:
    asn: {AS_A}
    router-id: {ID_A}
    vrfs:
      blue: {{ asn: {AS_B}, router-id: {ID_B}, multipath-any-as: true }}
    route-targets:
      - {{ import: ["rt:65001:1"] }}
      - {{ vrf: blue, export: ["rt:65001:2"] }}
    dampening: {{ enable: true, half-life: 600 }}
    rpki:
      caches:
        - {{ address: 172.16.9.9, port: 3323, refresh: 100 }}
      roas:
        - {{ prefix: 192.0.2.0/24, origin-as: {AS_A} }}
        - {{ prefix: 203.0.112.0/22, origin-as: {AS_B}, max-length: 24 }}
    policies:
      all:
        terms: [{{}}]
      unused:
        terms:
          - as-path-regex: "_65020_"
            rpki: valid
            next-hop: peer-address
            delete-all-communities: true
            delete-communities: ["65001:1"]
      out:
        terms:
          - {{ prefixes: [198.51.100.0/24], action: reject }}
          - {{ add-communities: ["65001:7"], med: 5 }}
    peer-groups:
      out:
        remote-as: {AS_B}
        import-policy: all
        export-policy: out
        hold-time: 60
      spokes: {{ remote-as: 65009, passive: true, next-hop-self: true, shutdown-message: bye }}
    bmp-stations:
      - {{ address: 172.16.9.9, port: 5000, vrf: blue }}
    listen-ranges:
      - {{ prefix: 10.9.0.0/16, peer-group: spokes, limit: 5 }}
    neighbors:
      - address: 172.16.2.1
        peer-group: out
        local-address: 172.16.1.1
      - address: 172.16.1.1
        vrf: blue
        remote-as: {AS_A}
        local-address: 172.16.2.1
        hold-time: 30
        import-policy: all
        export-policy: all
"""

    def routes(self, vrf):
        rows = json.loads(self.vapi.cli("show bgp routes | json"))
        return {r["prefix"]: r for r in rows if r["vrf"] == vrf}

    def test_yaml_config(self):
        """speakers, peers, networks and policies"""
        for i in range(100):
            r1 = self.routes(1)
            r0 = self.routes(0)
            if "192.0.2.0/24" in r1 and "172.16.2.0/24" in r0:
                break
            self.virtual_sleep(0.2)

        self.assertEqual(
            sorted(r1),
            ["172.16.2.0/24", "192.0.2.0/24", "203.0.112.0/22", "203.0.113.0/24"],
        )
        self.assertEqual(r1["172.16.2.0/24"]["from"], "local")
        self.assertEqual(r1["192.0.2.0/24"]["communities"], "65001:7")
        self.assertEqual(r1["192.0.2.0/24"]["med"], 5)
        self.assertEqual(r0["203.0.113.0/24"]["best"], "*")
        self.assertEqual(r0["172.16.2.0/24"]["med"], 9)
        self.assertEqual(r0["172.16.2.0/24"]["origin"], "incomplete")
        self.assertIn("bgp-ebgp", self.vapi.cli("show ip fib table 1 192.0.2.0/24"))

        # the neighbor has the settings of its group
        rows = json.loads(self.vapi.cli("show bgp neighbors | json"))
        self.assertEqual([r["peer_group"] for r in rows], ["out", ""])
        rows = json.loads(self.vapi.cli("show bgp listen-ranges | json"))
        self.assertEqual(
            [(r["prefix"], r["peer_group"], r["limit"]) for r in rows],
            [("10.9.0.0/16", "spokes", 5)],
        )

        rows = json.loads(self.vapi.cli("show bgp aggregates | json"))
        self.assertEqual(
            [(r["prefix"], r["routes"], r["summary_only"]) for r in rows],
            [("203.0.112.0/22", 1, "yes")],
        )
        rows = json.loads(self.vapi.cli("show bgp route-targets | json"))
        self.assertEqual(
            [(r["vrf"], r["import_rts"], r["export_rts"]) for r in rows],
            [(0, "rt:65001:1", ""), (1, "", "rt:65001:2")],
        )
        rows = json.loads(self.vapi.cli("show bgp rpki caches | json"))
        self.assertEqual(
            [(r["address"], r["port"], r["refresh"]) for r in rows],
            [("172.16.9.9", 3323, 100)],
        )
        self.assertEqual(r0["203.0.113.0/24"]["rpki"], "valid")

        # the defaults without the limits key
        rows = json.loads(self.vapi.cli("show bgp limits | json"))
        limits = {r["limit"]: r.get("maximum") for r in rows}
        self.assertEqual(limits["ipv4-unicast"], "none")
        self.assertEqual(limits["l2vpn-evpn"], 262144)
        self.assertGreater(limits["min-free-memory"], 0)


@unittest.skipIf(
    "bgp" in config.excluded_plugins or "vxlan" in config.excluded_plugins,
    "Exclude BGP and VXLAN plugin tests",
)
class TestBGPEvpn(VppTestCase):
    """BGP EVPN over VXLAN Test Case

    A in VRF 0 has bridge domain 10 with pg0, B in VRF 1 bridge domain 20 with
    pg1, both for VNI 100. The VTEP of B is the host behind pg2, so the test
    sees what A sends to B, and sends to A what B would.
    """

    VNI = 100
    MAC_0 = "02:00:00:00:00:a0"
    MAC_1 = "02:00:00:00:00:b1"

    cli = TestBGP.cli
    routes = TestBGP.routes
    neighbors = TestBGP.neighbors
    established = TestBGP.established
    wait_for = TestBGP.wait_for
    wait_established = TestBGP.wait_established

    @classmethod
    def setUpClass(cls):
        super(TestBGPEvpn, cls).setUpClass()
        cls.create_loopback_interfaces(2)
        cls.create_pg_interfaces(range(3))
        for i in cls.lo_interfaces + cls.pg_interfaces:
            i.admin_up()

    @classmethod
    def tearDownClass(cls):
        for i in cls.lo_interfaces + cls.pg_interfaces:
            i.admin_down()
        super(TestBGPEvpn, cls).tearDownClass()

    def setUp(self):
        super(TestBGPEvpn, self).setUp()
        VppIpTable(self, 1).add_vpp_config()
        for table_id, i in enumerate(self.lo_interfaces):
            i.set_table_ip4(table_id)
            i.config_ip4()
        self.pg2.config_ip4()
        self.pg2.resolve_arp()
        for i, table_id, nh_table_id in [(self.loop1, 0, 1), (self.loop0, 1, 0)]:
            VppIpRoute(
                self,
                i.local_ip4,
                32,
                [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=nh_table_id)],
                table_id=table_id,
            ).add_vpp_config()
        for bd_id, i in [(10, self.pg0), (20, self.pg1)]:
            self.cli(f"create bridge-domain {bd_id}")
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=bd_id
            )

        self.vtep_a = self.loop0.local_ip4
        self.vtep_b = self.pg2.remote_ip4
        self.cli(f"set bgp asn {AS_A} router-id {ID_A}")
        self.cli(f"set bgp asn {AS_A} router-id {ID_B} vrf 1")

    def tearDown(self):
        self.cli("delete bgp")
        for bd_id, i in [(10, self.pg0), (20, self.pg1)]:
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=bd_id, enable=0
            )
            # refused while a tunnel is left in it
            self.cli(f"create bridge-domain {bd_id} del")
        self.pg2.unconfig_ip4()
        for i in self.lo_interfaces:
            i.unconfig_ip4()
            i.set_table_ip4(0)
        super(TestBGPEvpn, self).tearDown()

    def add_peers(self, as_b=AS_A, extra=""):
        a, b = self.loop0.local_ip4, self.loop1.local_ip4
        extra = f"address-family l2vpn-evpn {extra}"
        self.cli(f"set bgp neighbor {b} remote-as {as_b} local-address {a} {extra}")
        self.cli(
            f"set bgp neighbor {a} remote-as {AS_A} vrf 1 local-address {b} {extra}"
        )

    def add_vnis(self, a="", b=""):
        self.cli(
            f"set bgp evpn vni {self.VNI} bridge-domain 10 local-address {self.vtep_a} {a}"
        )
        self.cli(
            f"set bgp evpn vni {self.VNI} bridge-domain 20 vrf 1 "
            f"local-address {self.vtep_b} {b}"
        )

    def show(self, what, vrf):
        # a port which is not used has no VRF
        rows = json.loads(self.vapi.cli(f"show bgp evpn {what} | json"))
        return [r for r in rows if r.get("vrf") == vrf]

    def macs(self, vrf):
        return {r["mac"]: r for r in self.show("macs", vrf)}

    def wait_mac(self, vrf, mac, type):
        return self.wait_for(
            lambda: self.macs(vrf).get(mac, {}).get("type") == type
            and self.macs(vrf)[mac],
            remark=f"{type} {mac} in VRF {vrf}",
        )

    def wait_tunnels(self):
        self.wait_for(
            lambda: all(
                [t["flood"] for t in self.show("tunnels", v)] == ["yes"] for v in (0, 1)
            ),
            remark="tunnels",
        )

    def learn(self, pg, mac):
        """a host with the address sends a frame into the bridge domain"""
        p = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / Raw(b"\xa5" * 64)
        pg.add_stream(p)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

    def start(self, **kwargs):
        self.add_peers()
        self.add_vnis(**kwargs)
        self.wait_established()
        self.wait_tunnels()

    def test_evpn_imet(self):
        """EVPN inclusive multicast routes and tunnels"""
        self.start()

        pfx_a = f"[3]:[{ID_A}:{self.VNI}]:[0]:[{self.vtep_a}]"
        pfx_b = f"[3]:[{ID_B}:{self.VNI}]:[0]:[{self.vtep_b}]"
        self.assertEqual(sorted(self.routes(0)), sorted([pfx_a, pfx_b]))
        r = self.routes(0)[pfx_b]
        self.assertEqual(r["best"], "*")
        self.assertEqual(r["next_hop"], self.vtep_b)
        self.assertEqual(r["vni"], self.VNI)
        self.assertIn(f"rt:{AS_A}:{self.VNI}", r["ext_communities"])

        self.assertEqual(self.show("tunnels", 0)[0]["vtep"], self.vtep_b)
        self.assertEqual(self.show("tunnels", 1)[0]["vtep"], self.vtep_a)

        # the tunnel goes with the VNI of the peer
        self.cli(f"delete bgp evpn vni {self.VNI} vrf 1")
        self.wait_for(lambda: not self.show("tunnels", 0), remark="tunnel gone")
        self.assertEqual(list(self.routes(0)), [pfx_a])

        # and with the session
        self.add_vnis()
        self.wait_tunnels()
        self.cli(f"delete bgp neighbor {self.loop1.local_ip4}")
        self.wait_for(lambda: not self.show("tunnels", 0), remark="tunnel gone")

    def test_evpn_mac(self):
        """EVPN MAC routes of learned addresses"""
        self.start()
        self.learn(self.pg1, self.MAC_1)
        self.wait_mac(1, self.MAC_1, "local")
        m = self.wait_mac(0, self.MAC_1, "remote")
        self.assertEqual(m["vtep"], self.vtep_b)
        self.assertEqual(m["sequence"], 0)

        r = self.routes(0)[f"[2]:[{ID_B}:{self.VNI}]:[0]:[{self.MAC_1}]"]
        self.assertEqual(r["vni"], self.VNI)
        self.assertEqual(r["next_hop"], self.vtep_b)
        self.assertIn(self.MAC_1, self.cli("show l2fib bd_id 10"))

        # the address is flushed at B
        self.cli("l2fib flush-mac bridge-domain 20")
        self.wait_for(lambda: self.MAC_1 not in self.macs(0), remark="withdrawal")
        self.assertNotIn(self.MAC_1, self.cli("show l2fib bd_id 10"))

    def test_evpn_api(self):
        """EVPN tunnels and MAC addresses by the API, and to a BMP station"""
        self.start()
        self.learn(self.pg1, self.MAC_1)
        self.wait_mac(1, self.MAC_1, "local")
        shown = self.wait_mac(0, self.MAC_1, "remote")

        t = [t for t in self.vapi.bgp_evpn_tunnel_dump() if t.table_id == 0]
        self.assertEqual(len(t), 1)
        self.assertEqual((str(t[0].vtep), t[0].vni), (self.vtep_b, self.VNI))
        self.assertEqual((t[0].n_macs, t[0].flood), (1, True))
        m = {m.table_id: m for m in self.vapi.bgp_evpn_mac_dump(all_vnis=True)}
        self.assertEqual((str(m[0].mac), m[0].is_local), (self.MAC_1, False))
        self.assertEqual(str(m[0].vtep), shown["vtep"])
        self.assertEqual(m[0].sw_if_index, t[0].sw_if_index)
        self.assertEqual(
            (m[1].is_local, m[1].sw_if_index), (True, self.pg1.sw_if_index)
        )
        m = self.vapi.bgp_evpn_mac_dump(table_id=0, vni=self.VNI)
        self.assertEqual([x.table_id for x in m], [0])
        v = {v.table_id: v for v in self.vapi.bgp_evpn_vni_dump()}
        self.assertEqual((v[0].is_up, v[0].n_remote_macs, v[0].n_tunnels), (True, 1, 1))
        self.assertEqual(v[1].n_local_macs, 1)
        self.assertEqual(
            [(i.type.value, i.value[:2]) for i in v[0].items],
            [(t, [2 << 16 | AS_A, self.VNI]) for t in (3, 4)],
        )
        r = self.vapi.bgp_evpn_duplicate_macs_clear(all_vnis=True, all_macs=True)
        self.assertEqual(r.n_macs, 0)
        view = VppEnum.vl_api_bgp_route_view_t.BGP_API_ROUTE_VIEW_RECEIVED
        # in as many parts as VPP makes of them
        r = list(
            self.vapi.vpp.details_iter(
                self.vapi.papi.bgp_route_get,
                view=view,
                all_families=True,
                neighbor=self.loop1.local_ip4,
            )
        )
        nlri = [
            f"[2]:[{ID_B}:{self.VNI}]:[0]:[{self.MAC_1}]",
            f"[3]:[{ID_B}:{self.VNI}]:[0]:[{self.vtep_b}]",
        ]
        self.assertEqual(sorted(x.nlri for x in r), nlri)
        self.assertEqual({(x.family, x.vni) for x in r}, {(2, self.VNI)})

        # the station has the routes which both speakers received before it, the
        # peer of B is one with a distinguisher
        h = self.pg2.remote_hosts[0]
        station = BmpStation(self, self.pg2, h)
        self.cli(f"set bgp bmp {h.ip4} port 5002")
        self.assertTrue(station.accept(5002))
        msgs = station.read()
        up = [(m["type"], m["rd"][4:]) for m in msgs if m["kind"] == station.UP]
        self.assertEqual(sorted(up), [(0, bytes(4)), (1, b"\0\0\0\x01")])
        routes = [m for m in msgs if m["kind"] == station.ROUTES and m["type"] == 0]
        # the two routes of B, and the End-of-RIB
        self.assertEqual(len(routes), 3)
        mac = bytes.fromhex(self.MAC_1.replace(":", ""))
        self.assertEqual(len([m for m in routes if mac in m["body"]]), 1)
        self.assertIn(b"\0\x19\x46", routes[-1]["body"])
        station.reset()

    def test_evpn_forwarding(self):
        """EVPN forwarding over the tunnels"""
        self.start()
        self.learn(self.pg1, self.MAC_1)
        self.wait_mac(0, self.MAC_1, "remote")

        # flooded and known unicast frames of pg0 go to B
        for dst in ("ff:ff:ff:ff:ff:ff", self.MAC_1):
            p = Ether(src=self.MAC_0, dst=dst) / Raw(b"\xa5" * 64)
            rx = self.send_and_expect(self.pg0, [p], self.pg2)[0]
            self.assertEqual(rx[IP].src, self.vtep_a)
            self.assertEqual(rx[IP].dst, self.vtep_b)
            self.assertEqual(rx[UDP].dport, 4789)
            inner = VXLAN(bytes(rx[UDP].payload))
            self.assertEqual(inner.vni, self.VNI)
            self.assertEqual(inner[Ether].src, self.MAC_0)
            self.assertEqual(inner[Ether].dst, dst)

        # a frame of B goes to pg0 and its source is not learned
        src = "02:00:00:00:00:b2"
        p = (
            Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
            / IP(src=self.vtep_b, dst=self.vtep_a)
            / UDP(sport=12345, dport=4789, chksum=0)
            / VXLAN(vni=self.VNI, flags=0x08)
            / Ether(src=src, dst=self.MAC_0)
            / Raw(b"\xa5" * 64)
        )
        rx = self.send_and_expect(self.pg2, [p], self.pg0)[0]
        self.assertEqual(rx[Ether].src, src)
        self.assertNotIn(src, self.cli("show l2fib bd_id 10"))

    def test_evpn_limits(self):
        """EVPN limits of the routes of a VNI and of the tunnels"""

        def limits():
            rows = json.loads(self.vapi.cli("show bgp limits | json"))
            return {(r["limit"], r.get("vrf")): r for r in rows}

        def rows(limit):
            return limits().get((limit, 0), {})

        # the inclusive multicast route and one address
        self.cli("set bgp limits routes-per-vni 2 tunnels 1")
        self.add_peers()
        self.add_vnis()
        self.wait_established()

        # one of the two VTEPs has its tunnel
        def tunnels():
            return [t for v in (0, 1) for t in self.show("tunnels", v)]

        self.wait_for(lambda: len(tunnels()) == 2, remark="tunnels")
        self.virtual_sleep(3)
        self.assertEqual([t["interface"] for t in tunnels()].count("failed"), 1)
        self.cli("set bgp limits routes-per-vni 2")
        self.wait_tunnels()

        self.learn(self.pg1, self.MAC_1)
        self.wait_mac(0, self.MAC_1, "remote")
        self.assertEqual(rows("routes-per-vni")["state"], "full")
        self.learn(self.pg1, "02:00:00:00:00:b7")
        self.wait_mac(1, "02:00:00:00:00:b7", "local")
        self.wait_for(
            lambda: rows("routes-per-vni")["refused"] == 1, remark="the limit"
        )
        self.assertNotIn("02:00:00:00:00:b7", self.macs(0))

        # the VNI gets its other address with a higher limit
        self.cli("set bgp limits")
        self.wait_mac(0, "02:00:00:00:00:b7", "remote")
        self.assertEqual(rows("routes-per-vni")["maximum"], 32768)

        self.cli(f"delete bgp evpn vni {self.VNI} vrf 1")
        self.wait_for(lambda: rows("routes-per-vni") == {}, remark="no routes")

    def test_evpn_mobility(self):
        """EVPN MAC mobility"""
        self.start()
        self.learn(self.pg0, self.MAC_0)
        self.wait_mac(1, self.MAC_0, "remote")

        # to B and back, each move has the next sequence number
        for seq, pg, new, old in [(1, self.pg1, 1, 0), (2, self.pg0, 0, 1)]:
            self.learn(pg, self.MAC_0)
            self.assertEqual(self.wait_mac(new, self.MAC_0, "local")["sequence"], seq)
            self.assertEqual(self.wait_mac(old, self.MAC_0, "remote")["sequence"], seq)

        # it stays there
        self.virtual_sleep(3)
        self.assertEqual(self.macs(0)[self.MAC_0]["type"], "local")
        self.assertEqual(self.macs(1)[self.MAC_0]["type"], "remote")
        self.assertEqual(self.macs(0)[self.MAC_0]["sequence"], 2)

    def test_evpn_static_mac(self):
        """EVPN static addresses do not move"""
        self.start()
        self.cli(f"l2fib add {self.MAC_0} 10 {self.pg0.name} static")
        m = self.wait_mac(1, self.MAC_0, "remote")
        self.assertEqual(m["static"], "yes")

        self.learn(self.pg1, self.MAC_0)
        self.virtual_sleep(3)
        self.assertEqual(self.macs(1)[self.MAC_0]["type"], "remote")
        self.assertEqual(self.macs(0)[self.MAC_0]["type"], "local")

    def test_evpn_route_targets(self):
        """EVPN route targets and route distinguishers"""
        self.add_peers()
        self.add_vnis(
            a="rd 65001:7 import-rt rt:65001:2 export-rt rt:65001:1",
            b="import-rt rt:65001:3 export-rt rt:65001:2",
        )
        self.wait_established()
        self.wait_for(lambda: self.show("tunnels", 0), remark="tunnel of A")

        # B does not import the route of A
        self.assertIn(f"[3]:[65001:7]:[0]:[{self.vtep_a}]", self.routes(1))
        self.assertEqual(self.show("tunnels", 1), [])

        self.add_vnis(
            a="rd 65001:7 import-rt rt:65001:2 export-rt rt:65001:1",
            b="import-rt rt:65001:3 import-rt rt:65001:1 export-rt rt:65001:2",
        )
        self.wait_tunnels()

    def test_evpn_ebgp(self):
        """EVPN over an eBGP session"""
        self.cli(f"set bgp asn {AS_C} router-id {ID_B} vrf 1")
        self.cli("set bgp policy all term 10")
        self.add_peers(as_b=AS_C, extra="import-policy all export-policy all")
        rt = "import-rt rt:1:1 export-rt rt:1:1"
        self.add_vnis(a=rt, b=rt)
        self.wait_established()
        self.wait_tunnels()

        # the next hop is the VTEP, not the address of the session
        r = self.routes(0)[f"[3]:[{ID_B}:{self.VNI}]:[0]:[{self.vtep_b}]"]
        self.assertEqual(r["next_hop"], self.vtep_b)
        self.assertEqual(r["as_path"], str(AS_C))

    def explain(self, vrf=0, args=""):
        rows = json.loads(
            self.vapi.cli(f"show bgp evpn routes vrf {vrf} {args} | json")
        )
        return {(r["prefix"], r["from"]): r for r in rows}

    def test_evpn_arp_suppression(self):
        """EVPN ARP and neighbor discovery suppression"""
        ip4, ip6 = "10.5.5.5", "2001:db8:5::5"
        self.start(a="arp-suppress")
        self.learn(self.pg1, self.MAC_1)
        for ip in (ip4, ip6):
            self.cli(f"set bgp evpn route vni 100 vrf 1 mac {self.MAC_1} ip {ip}")
        self.wait_for(
            lambda: self.macs(0).get(self.MAC_1, {}).get("ips", "").split()
            in ([ip4, ip6], [ip6, ip4]),
            remark="the addresses",
        )

        bcast = "ff:ff:ff:ff:ff:ff"
        arp = Ether(src=self.MAC_0, dst=bcast) / ARP(
            op="who-has", hwsrc=self.MAC_0, psrc="10.5.5.1", pdst=ip4
        )
        rx = self.send_and_expect(self.pg0, [arp], self.pg0)[0]
        self.assertEqual(rx[ARP].op, 2)
        self.assertEqual(rx[ARP].hwsrc, self.MAC_1)
        self.assertEqual(rx[ARP].psrc, ip4)
        self.pg2.assert_nothing_captured(remark="the request is not flooded")

        # one for an address which is not known is flooded
        arp[ARP].pdst = "10.5.5.9"
        self.send_and_expect(self.pg0, [arp], self.pg2)

        nsma = in6_getnsma(socket.inet_pton(socket.AF_INET6, ip6))
        ns = (
            Ether(src=self.MAC_0, dst=in6_getnsmac(nsma))
            / IPv6(
                src="2001:db8:5::1",
                dst=socket.inet_ntop(socket.AF_INET6, nsma),
                hlim=255,
            )
            / ICMPv6ND_NS(tgt=ip6)
            / ICMPv6NDOptSrcLLAddr(lladdr=self.MAC_0)
        )
        rx = self.send_and_expect(self.pg0, [ns], self.pg0)[0]
        self.assertEqual(rx[ICMPv6ND_NA].tgt, ip6)
        self.assertEqual(rx[ICMPv6NDOptDstLLAddr].lladdr, self.MAC_1)

        # a withdrawn address is flooded again
        self.cli(f"delete bgp evpn route vni 100 vrf 1 mac {self.MAC_1} ip {ip4}")
        self.wait_for(
            lambda: self.macs(0)[self.MAC_1]["ips"] == ip6, remark="the withdrawal"
        )
        arp[ARP].pdst = ip4
        self.send_and_expect(self.pg0, [arp], self.pg2)

        # and all of them once it is off, as is ARP termination
        self.add_vnis()
        self.wait_tunnels()
        self.wait_mac(0, self.MAC_1, "remote")
        self.assertEqual(self.macs(0)[self.MAC_1]["ips"], "")
        self.assertNotIn(ip6, self.cli("show bridge-domain 10 detail"))
        self.send_and_expect(self.pg0, [ns], self.pg2)

    def test_evpn_duplicate_mac(self):
        """EVPN duplicate MAC addresses"""
        self.cli("set bgp evpn duplicate-macs max-moves 3 time 60")
        self.start()
        self.learn(self.pg0, self.MAC_0)
        self.wait_mac(1, self.MAC_0, "remote")
        for pg, vrf in [(self.pg1, 1), (self.pg0, 0), (self.pg1, 1)]:
            self.learn(pg, self.MAC_0)
            self.wait_mac(vrf, self.MAC_0, "local")
            self.wait_mac(1 - vrf, self.MAC_0, "remote")
        self.assertEqual(self.macs(0)[self.MAC_0]["moves"], 3)

        # one move too many, its route is withdrawn
        self.learn(self.pg0, self.MAC_0)
        m = self.wait_mac(0, self.MAC_0, "duplicate")
        self.assertEqual(m["moves"], 4)
        pfx = f"[2]:[{ID_A}:{self.VNI}]:[0]:[{self.MAC_0}]"
        self.wait_for(lambda: pfx not in self.routes(1), remark="withdrawal")
        self.virtual_sleep(5)
        self.assertEqual(self.macs(0)[self.MAC_0]["type"], "duplicate")
        self.assertNotIn(pfx, self.routes(0))
        reasons = [r["reason"] for r in self.explain(0, f"mac {self.MAC_0}").values()]
        self.assertTrue(all("duplicate" in r for r in reasons), reasons)

        # the operator clears it on both, and another address is left alone
        self.assertIn(
            "0 dup", self.cli(f"clear bgp evpn duplicate-macs mac {self.MAC_1}")
        )
        self.assertIn("1 dup", self.cli("clear bgp evpn duplicate-macs vni 100 vrf 0"))
        self.cli("clear bgp evpn duplicate-macs")
        self.learn(self.pg0, self.MAC_0)
        self.wait_mac(0, self.MAC_0, "local")
        self.wait_mac(1, self.MAC_0, "remote")

        # the moves are forgotten after the time
        self.learn(self.pg1, self.MAC_0)
        self.wait_mac(1, self.MAC_0, "local")
        self.assertEqual(self.wait_mac(0, self.MAC_0, "remote")["moves"], 1)
        self.virtual_sleep(62)
        self.assertEqual(self.macs(0)[self.MAC_0]["moves"], 0)

        # without the detection it moves as often as it wants
        self.cli("set bgp evpn duplicate-macs disable")
        for _ in range(3):
            for pg, vrf in [(self.pg0, 0), (self.pg1, 1)]:
                self.learn(pg, self.MAC_0)
                self.wait_mac(vrf, self.MAC_0, "local")
                self.wait_mac(1 - vrf, self.MAC_0, "remote")

    def test_evpn_rt_any_as(self):
        """EVPN route targets of any AS and sets of them"""
        self.add_peers()
        self.cli(
            "set bgp evpn rt-set fabric import-rt rt:*:100 export-rt rt:4200000001:100"
        )
        self.add_vnis(a="rt-set fabric", b="import-rt rt:*:100 export-rt rt:65009:100")
        self.wait_established()
        self.wait_tunnels()
        v = self.show("vnis", 0)[0]
        self.assertEqual(v["import_rts"], "rt:*:100")
        self.assertEqual(v["export_rts"], "rt:4200000001:100")

        # another number is not imported
        self.cli("set bgp evpn rt-set fabric import-rt rt:*:101 export-rt rt:65000:100")
        self.wait_for(lambda: self.show("tunnels", 0) == [], remark="tunnel gone")
        self.assertEqual(self.show("vnis", 0)[0]["export_rts"], "rt:65000:100")
        r = self.explain(0, "type 3 neighbor " + self.loop1.local_ip4)
        self.assertEqual(
            [x["reason"] for x in r.values()], ["none of its route targets is imported"]
        )
        self.cli("set bgp evpn rt-set second import-rt rt:65009:100")
        self.add_vnis(
            a="rt-set fabric rt-set second",
            b="import-rt rt:*:100 export-rt rt:65009:100",
        )
        self.wait_tunnels()

        for cmd in (
            "delete bgp evpn rt-set second",
            "delete bgp evpn rt-set none",
            "set bgp evpn rt-set second",
            "set bgp evpn rt-set second export-rt rt:*:1",
            "set bgp evpn vni 100 bridge-domain 10 rt-set none",
        ):
            with self.assertRaises(CliFailedCommandError, msg=cmd):
                self.vapi.cli(cmd)
        self.add_vnis()
        self.wait_tunnels()
        self.cli("delete bgp evpn rt-set second")
        rows = json.loads(self.vapi.cli("show bgp evpn rt-sets | json"))
        self.assertEqual([r["name"] for r in rows], ["fabric"])

    def test_evpn_manual_route(self):
        """EVPN routes of the configuration and why routes are used"""
        mac = "02:00:00:00:00:c1"
        # before its VNI
        self.cli(f"set bgp evpn route vni 100 vrf 1 mac {mac} ip 10.5.5.6 static")
        self.start()
        m = self.wait_mac(0, mac, "remote")
        self.assertEqual(m["static"], "yes")
        self.assertEqual(m["vtep"], self.vtep_b)

        peer = self.loop1.local_ip4
        r = self.explain(0, f"mac {mac}")
        self.assertEqual(len(r), 1)
        r = list(r.values())[0]
        self.assertEqual((r["used"], r["from"], r["vni"]), ("yes", peer, 100))
        self.assertIn("tunnel", r["reason"])
        r = list(self.explain(1, "ip 10.5.5.6").values())[0]
        self.assertEqual(r["reason"], "originated by this VPP")

        # the filters
        for args, n in [
            ("bridge-domain 10", 3),
            (f"rd {ID_B}:100", 2),
            ("type 3", 2),
            ("vni 101", 0),
            ("rt rt:*:100", 3),
            ("rt rt:1:1", 0),
            (f"neighbor {peer}", 2),
            ("prefix 10.0.0.0/8", 0),
        ]:
            self.assertEqual(len(self.explain(0, args)), n, args)

        # a learned address with the same prefix is another path of it
        mac2 = "02:00:00:00:00:c2"
        self.learn(self.pg1, mac2)
        self.wait_mac(0, mac2, "remote")
        self.cli(f"set bgp evpn route vni 100 vrf 1 mac {mac2}")
        self.cli(f"delete bgp evpn route vni 100 vrf 1 mac {mac2}")
        self.virtual_sleep(2)
        self.assertEqual(self.macs(0)[mac2]["type"], "remote")

        # without the VNI here
        self.cli("delete bgp evpn vni 100")
        r = list(self.explain(0, f"mac {mac}").values())[0]
        self.assertEqual((r["used"], r["reason"]), ("no", "its VNI is not configured"))
        self.cli(f"delete bgp evpn route vni 100 vrf 1 mac {mac} ip 10.5.5.6")
        self.wait_for(lambda: not self.explain(0, f"mac {mac}"), remark="withdrawal")

    def test_evpn_bridge_domain(self):
        """EVPN VNI whose bridge domain comes later"""
        self.cli(f"set bgp evpn vni 200 bridge-domain 30 local-address {self.vtep_a}")
        v = self.show("vnis", 0)[0]
        self.assertEqual(v["state"], "no bridge domain")
        self.assertEqual(self.routes(0), {})

        self.cli("create bridge-domain 30")
        self.wait_for(lambda: self.show("vnis", 0)[0]["state"] == "up", remark="VNI up")
        self.assertEqual(len(self.routes(0)), 1)
        self.cli("create bridge-domain 30 del")
        self.wait_for(lambda: self.routes(0) == {}, remark="routes gone")

    def test_evpn_bad_vni(self):
        """EVPN VNIs which are refused"""
        self.add_vnis()
        for args in (
            "200 bridge-domain 10",
            "200 bridge-domain 30 rd 1",
            "200 bridge-domain 30 import-rt soo:1:1",
        ):
            try:
                self.vapi.cli(f"set bgp evpn vni {args}")
            except CliFailedCommandError:
                pass
            self.assertEqual([v["vni"] for v in self.show("vnis", 0)], [self.VNI], args)


@unittest.skipIf(
    "bgp" in config.excluded_plugins or "vxlan" in config.excluded_plugins,
    "Exclude BGP and VXLAN plugin tests",
)
class TestBGPEvpnMultihoming(VppTestCase):
    """BGP EVPN IP prefixes and Ethernet segments Test Case

    A, B and C are speakers in the VRFs 0, 1 and 2 with sessions to each other.
    VNI 100 is in their bridge domains 10, 20 and 30 with the ports pg0, pg1 and
    none, the VNI of IP routing 9000 in 11, 21 and 31 with BVIs in the VRFs 101,
    102 and 103. pg3 is in VRF 101. The VTEPs of B and C are hosts behind pg2.
    """

    VNI = 100
    L3VNI = 9000
    ESI = "00:11:22:33:44:55:66:77:88:99"
    MAC_0 = "02:00:00:00:00:a0"

    cli = TestBGP.cli
    routes = TestBGP.routes
    wait_for = TestBGP.wait_for
    show = TestBGPEvpn.show
    macs = TestBGPEvpn.macs
    wait_mac = TestBGPEvpn.wait_mac
    learn = TestBGPEvpn.learn

    @classmethod
    def setUpClass(cls):
        super(TestBGPEvpnMultihoming, cls).setUpClass()
        cls.create_loopback_interfaces(6)
        cls.create_pg_interfaces(range(4))
        for i in cls.lo_interfaces + cls.pg_interfaces:
            i.admin_up()

    @classmethod
    def tearDownClass(cls):
        for i in cls.lo_interfaces + cls.pg_interfaces:
            i.admin_down()
        super(TestBGPEvpnMultihoming, cls).tearDownClass()

    def setUp(self):
        super(TestBGPEvpnMultihoming, self).setUp()
        self.speakers = self.lo_interfaces[:3]
        self.bvis = self.lo_interfaces[3:]
        for table_id in (1, 2, 101, 102, 103):
            VppIpTable(self, table_id).add_vpp_config()
            VppIpTable(self, table_id, is_ip6=1).add_vpp_config()
        for vrf, i in enumerate(self.speakers):
            i.set_table_ip4(vrf)
            i.config_ip4()
        for vrf, i in enumerate(self.speakers):
            for other in range(3):
                if other != vrf:
                    VppIpRoute(
                        self,
                        i.local_ip4,
                        32,
                        [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=vrf)],
                        table_id=other,
                    ).add_vpp_config()
        self.pg2.generate_remote_hosts(2)
        self.pg2.config_ip4()
        self.pg2.configure_ipv4_neighbors()
        for vrf in 1, 2:
            for h in self.pg2.remote_hosts:
                VppIpRoute(
                    self,
                    h.ip4,
                    32,
                    [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=0)],
                    table_id=vrf,
                ).add_vpp_config()

        self.pg3.set_table_ip4(101)
        self.pg3.set_table_ip6(101)
        self.pg3.config_ip4()
        self.pg3.config_ip6()
        self.pg3.resolve_arp()
        self.pg3.resolve_ndp()

        for vrf, i in enumerate(self.bvis):
            i.set_table_ip4(101 + vrf)
            i.set_table_ip6(101 + vrf)
            self.cli(f"create bridge-domain {10 * vrf + 10}")
            self.cli(f"create bridge-domain {10 * vrf + 11}")
            i.config_ip4()
            i.config_ip6()
            self.cli(f"set interface l2 bridge {i.name} {10 * vrf + 11} bvi")
        for vrf, i in enumerate([self.pg0, self.pg1]):
            self.cli(f"set interface l2 bridge {i.name} {10 * vrf + 10}")

        self.vteps = [self.speakers[0].local_ip4]
        self.vteps += [h.ip4 for h in self.pg2.remote_hosts]
        for vrf in range(3):
            self.cli(
                f"set bgp asn {AS_A} router-id 10.255.0.{vrf + 1} maximum-paths 4"
                + (f" vrf {vrf}" if vrf else "")
            )
        for vrf in range(3):
            for other in range(3):
                if other != vrf:
                    self.cli(
                        f"set bgp neighbor {self.speakers[other].local_ip4} "
                        f"remote-as {AS_A} vrf {vrf} "
                        f"local-address {self.speakers[vrf].local_ip4} "
                        f"address-family l2vpn-evpn"
                    )

    def tearDown(self):
        self.cli("delete bgp")
        for i in self.pg0, self.pg1, *self.bvis:
            self.cli(f"set interface l3 {i.name}")
        for vrf, i in enumerate(self.bvis):
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.set_table_ip4(0)
            i.set_table_ip6(0)
            # refused while a tunnel is left in it
            self.cli(f"create bridge-domain {10 * vrf + 10} del")
            self.cli(f"create bridge-domain {10 * vrf + 11} del")
        self.pg3.unconfig_ip4()
        self.pg3.unconfig_ip6()
        self.pg3.set_table_ip4(0)
        self.pg3.set_table_ip6(0)
        self.pg2.unconfig_ip4()
        for i in self.speakers:
            i.unconfig_ip4()
            i.set_table_ip4(0)
        super(TestBGPEvpnMultihoming, self).tearDown()

    def add_l3(self, vrf, args=""):
        self.cli(
            f"set bgp evpn vni {self.L3VNI} bridge-domain {10 * vrf + 11} vrf {vrf} "
            f"local-address {self.vteps[vrf]} l3 {args}"
        )

    def add_l2(self):
        for vrf in range(3):
            self.cli(
                f"set bgp evpn vni {self.VNI} bridge-domain {10 * vrf + 10} vrf {vrf} "
                f"local-address {self.vteps[vrf]}"
            )
        self.wait_for(
            lambda: all(len(self.show("tunnels", vrf)) == 2 for vrf in range(3)),
            remark="tunnels",
        )

    def next_hops(self, prefix, vrf=0):
        for r in self.show("prefixes", vrf):
            if r["prefix"] == prefix:
                return r["next_hops"].split()
        return []

    def wait_next_hops(self, prefix, next_hops, vrf=0):
        self.wait_for(
            lambda: self.next_hops(prefix, vrf) == sorted(next_hops, key=ip_address),
            remark=f"{prefix} by {next_hops}",
        )

    def set_segment(self, vrf, args=""):
        self.cli(
            f"set bgp evpn segment {self.ESI} "
            f"interface {self.pg_interfaces[vrf].name} {args}"
        )

    def segment(self, vrf):
        for r in self.show("segments", vrf):
            if r["segment"] == self.ESI:
                return r
        return {}

    def wait_forwarder(self, vrf, algorithm="modulo"):
        """it is the one of A and B"""

        def ok():
            return all(
                self.segment(v).get("forwarder") == ("yes" if v == vrf else "no")
                and self.segment(v)["algorithm"] == algorithm
                for v in (0, 1)
            )

        self.wait_for(ok, remark=f"forwarder {vrf} by {algorithm}")

    def test_segment_api(self):
        """Ethernet segments by the API"""
        self.add_l2()
        esi = bytes.fromhex(self.ESI.replace(":", ""))
        for pg in self.pg0, self.pg1:
            self.vapi.bgp_evpn_segment_set(
                sw_if_index=pg.sw_if_index, esi=esi, single_active=True, df_algorithm=1
            )
        self.wait_for(
            lambda: all(
                self.segment(v).get("forwarder") in ("yes", "no") for v in (0, 1)
            )
            and len(self.segment(0)["pes"].split()) == 2,
            remark="election",
        )
        d = {d.sw_if_index: d for d in self.vapi.bgp_evpn_segment_dump()}
        self.assertEqual(
            sorted(d), sorted([self.pg0.sw_if_index, self.pg1.sw_if_index])
        )
        for vrf, pg in enumerate([self.pg0, self.pg1]):
            r = d[pg.sw_if_index]
            self.assertEqual((r.esi, r.single_active, r.df_algorithm), (esi, True, 1))
            self.assertEqual((r.is_used, r.is_waiting), (True, False))
            self.assertEqual(r.is_df, self.segment(vrf)["forwarder"] == "yes")
            self.assertEqual(sorted(str(a) for a in r.pes), sorted(self.vteps[:2]))
        self.assertEqual(len([r for r in d.values() if r.is_df]), 1)
        for pg in self.pg0, self.pg1:
            self.vapi.bgp_evpn_segment_del(sw_if_index=pg.sw_if_index)
        self.assertEqual(self.vapi.bgp_evpn_segment_dump(), [])

    def vxlan(self, vrf, vni, inner):
        """a packet from the VTEP of the speaker to that of A"""
        return (
            Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
            / IP(src=self.vteps[vrf], dst=self.vteps[0])
            / UDP(sport=12345, dport=4789, chksum=0)
            / VXLAN(vni=vni, flags=0x08)
            / inner
        )

    def frame(self, dst, src="02:00:00:00:00:c1"):
        return Ether(src=src, dst=dst) / Raw(b"\xa5" * 64)

    def test_evpn_prefix(self):
        """EVPN IP prefix routes"""
        self.add_l3(0, "redistribute connected")
        self.add_l3(1, "network 198.51.100.0/24 network 2001:db8:5::/48")
        self.wait_next_hops("198.51.100.0/24", [self.vteps[1]])
        self.wait_next_hops("2001:db8:5::/48", [self.vteps[1]])

        r = self.routes(0)[f"[5]:[10.255.0.2:{self.L3VNI}]:[0]:[198.51.100.0/24]"]
        self.assertEqual(r["vni"], self.L3VNI)
        self.assertEqual(r["next_hop"], self.vteps[1])
        self.assertNotIn(f"[3]:[10.255.0.2:{self.L3VNI}]", str(self.routes(0)))

        # to B, with the MAC addresses of the routers
        for ip, dst in [(IP, "198.51.100.7"), (IPv6, "2001:db8:5::7")]:
            src = self.pg3.remote_ip4 if ip == IP else self.pg3.remote_ip6
            p = (
                Ether(src=self.pg3.remote_mac, dst=self.pg3.local_mac)
                / ip(src=src, dst=dst)
                / UDP(sport=1, dport=2)
                / Raw(b"\xa5" * 64)
            )
            rx = self.send_and_expect(self.pg3, [p], self.pg2)[0]
            self.assertEqual(rx[IP].src, self.vteps[0])
            self.assertEqual(rx[IP].dst, self.vteps[1])
            inner = VXLAN(bytes(rx[UDP].payload))
            self.assertEqual(inner.vni, self.L3VNI)
            self.assertEqual(inner[Ether].src, str(self.bvis[0].local_mac))
            self.assertEqual(inner[Ether].dst, str(self.bvis[1].local_mac))
            self.assertEqual(inner[ip].dst, dst)

        # and from B to the connected network of A
        net = str(ip_network(f"{self.pg3.local_ip4}/24", strict=False))
        self.wait_next_hops(net, [self.vteps[0]], vrf=1)
        inner = (
            Ether(src=self.bvis[1].local_mac, dst=self.bvis[0].local_mac)
            / IP(src="198.51.100.7", dst=self.pg3.remote_ip4)
            / UDP(sport=1, dport=2)
            / Raw(b"\xa5" * 64)
        )
        rx = self.send_and_expect(
            self.pg2, [self.vxlan(1, self.L3VNI, inner)], self.pg3
        )[0]
        self.assertEqual(rx[IP].dst, self.pg3.remote_ip4)
        self.assertEqual(rx[IP].ttl, 63)

        # the MAC address of the BVI of B changes
        mac = "02:00:00:00:99:01"
        old = str(self.bvis[1].local_mac)
        self.cli(f"set interface mac address {self.bvis[1].name} {mac}")
        self.wait_for(
            lambda: [t["router_mac"] for t in self.show("tunnels", 0)] == [mac],
            remark="router MAC",
        )

        # it has that of A, which can not be used
        self.cli(
            f"set interface mac address {self.bvis[1].name} {self.bvis[0].local_mac}"
        )
        self.wait_next_hops("198.51.100.0/24", [])
        self.cli(f"set interface mac address {self.bvis[1].name} {old}")
        self.wait_next_hops("198.51.100.0/24", [self.vteps[1]])

        self.add_l3(1)
        self.wait_next_hops("198.51.100.0/24", [])
        self.assertNotIn("198.51.100.0/24", self.cli("show ip fib table 101"))
        self.wait_for(lambda: not self.show("tunnels", 0), remark="tunnel gone")

    def test_evpn_prefix_ecmp(self):
        """EVPN IP prefix of two VTEPs"""
        prefix = "198.51.100.0/24"
        self.add_l3(0)
        self.add_l3(1, f"network {prefix}")
        self.add_l3(2, f"network {prefix}")
        self.wait_next_hops(prefix, self.vteps[1:])

        tx = [
            Ether(src=self.pg3.remote_mac, dst=self.pg3.local_mac)
            / IP(src=self.pg3.remote_ip4, dst="198.51.100.7")
            / UDP(sport=1000 + i, dport=2)
            / Raw(b"\xa5" * 64)
            for i in range(64)
        ]
        rx = self.send_and_expect(self.pg3, tx, self.pg2)
        self.assertEqual({p[IP].dst for p in rx}, set(self.vteps[1:]))

        # without ECMP the lowest address is used
        speaker = f"set bgp asn {AS_A} router-id 10.255.0.1 maximum-paths"
        self.cli(f"{speaker} 1")
        self.wait_next_hops(prefix, self.vteps[1:2])
        self.cli(f"{speaker} 4")
        self.wait_next_hops(prefix, self.vteps[1:])

        self.cli(f"delete bgp evpn vni {self.L3VNI} vrf 1")
        self.wait_next_hops(prefix, self.vteps[2:])
        rx = self.send_and_expect(self.pg3, tx, self.pg2)
        self.assertEqual({p[IP].dst for p in rx}, set(self.vteps[2:]))

    def test_evpn_prefix_bvi(self):
        """EVPN VNI of IP routing whose BVI comes later"""
        prefix = "198.51.100.0/24"
        bvi = self.bvis[0].name
        self.cli(f"set interface l3 {bvi}")
        self.add_l3(0, "network 192.0.2.0/24")
        self.add_l3(1, f"network {prefix}")
        self.wait_for(lambda: self.show("prefixes", 0), remark="route")
        self.assertEqual(self.next_hops(prefix), [])
        self.assertEqual(self.show("vnis", 0)[0]["state"], "no BVI")
        self.assertEqual(self.next_hops("192.0.2.0/24", 1), [])

        self.cli(f"set interface l2 bridge {bvi} 11 bvi")
        self.wait_next_hops(prefix, self.vteps[1:2])
        self.wait_next_hops("192.0.2.0/24", self.vteps[:1], vrf=1)

        self.cli(f"set interface l3 {bvi}")
        self.wait_next_hops(prefix, [])
        self.wait_next_hops("192.0.2.0/24", [], vrf=1)

    def test_evpn_segment_forwarder(self):
        """EVPN election of the designated forwarder"""
        self.add_l2()
        self.set_segment(0)
        self.set_segment(1)
        self.assertEqual(self.segment(0).get("forwarder", "waiting"), "waiting")
        pes = sorted(self.vteps[:2], key=ip_address)
        modulo = self.vteps.index(pes[self.VNI % 2])
        self.wait_forwarder(modulo)
        self.assertEqual(self.segment(0)["pes"].split(), pes)
        # C has no port on the segment
        self.assertEqual(self.segment(2)["interface"], "-")
        self.assertEqual(self.segment(2)["pes"].split(), pes)

        for vrf in 0, 1:
            for alg, prefs in [
                ("highest-preference", (100, 200)),
                ("lowest-preference", (200, 100)),
            ]:
                for v in 0, 1:
                    pref = prefs[v == vrf]
                    self.set_segment(v, f"df-algorithm {alg} df-preference {pref}")
                self.wait_forwarder(vrf, alg)

        # they do not agree
        self.set_segment(0, "df-algorithm hrw")
        self.wait_forwarder(modulo)
        self.set_segment(1, "df-algorithm hrw")
        self.wait_for(
            lambda: sorted(self.segment(v)["forwarder"] for v in (0, 1))
            == ["no", "yes"]
            and self.segment(0)["algorithm"] == "hrw",
            remark="forwarder by hrw",
        )

    def test_evpn_segment_flood(self):
        """EVPN flooded packets to an Ethernet segment"""
        self.add_l2()
        bcast = "ff:ff:ff:ff:ff:ff"
        self.send_and_expect(
            self.pg2, [self.vxlan(2, self.VNI, self.frame(bcast))], self.pg0
        )

        self.set_segment(0)
        self.set_segment(1)
        pes = sorted(self.vteps[:2], key=ip_address)
        self.wait_forwarder(self.vteps.index(pes[self.VNI % 2]))
        # the other tests of A need it to be the forwarder
        self.assertEqual(pes[self.VNI % 2], self.vteps[0])
        self.learn(self.pg0, self.MAC_0)
        self.wait_mac(0, self.MAC_0, "local")

        # A is it: from C, but not from B, which sent it to the segment itself
        self.send_and_expect(
            self.pg2, [self.vxlan(2, self.VNI, self.frame(bcast))], self.pg0
        )
        self.send_and_assert_no_replies(
            self.pg2, [self.vxlan(1, self.VNI, self.frame(bcast))]
        )
        # a known address is not flooded
        for vrf in 1, 2:
            self.send_and_expect(
                self.pg2, [self.vxlan(vrf, self.VNI, self.frame(self.MAC_0))], self.pg0
            )

        # B is it with an odd VNI
        for vrf in range(3):
            self.cli(f"delete bgp evpn vni {self.VNI} vrf {vrf}")
        self.VNI = 101
        self.add_l2()
        self.wait_forwarder(1)
        self.learn(self.pg0, self.MAC_0)
        self.wait_mac(0, self.MAC_0, "local")
        for vrf in 1, 2:
            self.send_and_assert_no_replies(
                self.pg2, [self.vxlan(vrf, self.VNI, self.frame(bcast))]
            )
            self.send_and_expect(
                self.pg2, [self.vxlan(vrf, self.VNI, self.frame(self.MAC_0))], self.pg0
            )

        # not on a segment any more
        self.cli(f"delete bgp evpn segment interface {self.pg0.name}")
        self.send_and_expect(
            self.pg2, [self.vxlan(2, self.VNI, self.frame(bcast))], self.pg0
        )

    def test_evpn_segment_macs(self):
        """EVPN MAC addresses of an Ethernet segment"""
        self.add_l2()
        self.set_segment(0)
        self.set_segment(1)
        self.wait_for(
            lambda: len(self.segment(2).get("pes", "").split()) == 2, remark="segment"
        )

        # those of A are on the port of B, and C uses both for them
        macs = [f"02:00:00:00:01:{i:02x}" for i in range(16)]
        for mac in macs:
            self.learn(self.pg0, mac)
        for mac in macs:
            m = self.wait_mac(1, mac, "remote")
            self.assertEqual(m["interface"], self.pg1.name)
            self.assertEqual(m["segment"], self.ESI)
            self.wait_mac(2, mac, "remote")
        c = self.macs(2)
        self.assertEqual({c[mac]["vtep"] for mac in macs}, set(self.vteps[:2]))
        self.assertIn(macs[0], self.cli("show l2fib bd_id 20"))

        # B learns one too, which is no move
        self.learn(self.pg1, macs[0])
        self.virtual_sleep(3)
        for vrf in 0, 1, 2:
            self.assertEqual(self.macs(vrf)[macs[0]]["sequence"], 0)
        self.assertEqual(self.macs(0)[macs[0]]["type"], "local")

        # A loses the segment, C uses B at once for all which B has
        self.cli("l2fib flush-mac bridge-domain 20")
        for mac in macs:
            self.learn(self.pg1, mac)
        self.pg0.admin_down()
        self.wait_for(
            lambda: self.segment(2)["pes"] == self.vteps[1], remark="withdrawal"
        )
        self.assertEqual(
            {m["vtep"] for m in self.macs(2).values()} - {self.vteps[1]}, set()
        )
        self.pg0.admin_up()

    def test_evpn_segment_single_active(self):
        """EVPN single-active Ethernet segment"""
        self.add_l2()
        self.set_segment(0, "single-active")
        self.set_segment(1, "single-active")
        self.wait_for(
            lambda: len(self.segment(2).get("pes", "").split()) == 2, remark="segment"
        )
        self.assertEqual(self.segment(2)["mode"], "single-active")

        # C uses the one which has the address
        macs = [f"02:00:00:00:01:{i:02x}" for i in range(16)]
        for mac in macs:
            self.learn(self.pg0, mac)
        for mac in macs:
            self.assertEqual(self.wait_mac(2, mac, "remote")["vtep"], self.vteps[0])

        # the segment goes away on both, the addresses stay
        self.cli(f"delete bgp evpn segment interface {self.pg0.name}")
        self.cli(f"delete bgp evpn segment interface {self.pg1.name}")
        self.wait_for(lambda: self.segment(2) == {}, remark="segment gone")
        m = self.wait_mac(2, macs[0], "remote")
        self.assertEqual((m["vtep"], m["segment"]), (self.vteps[0], "-"))

    def test_evpn_interface_delete(self):
        """EVPN deletion of the BVI and of a port on a segment"""
        prefix = "198.51.100.0/24"
        self.add_l2()
        self.add_l3(0)
        self.add_l3(1, f"network {prefix}")
        self.wait_next_hops(prefix, self.vteps[1:2])
        self.cli(f"set interface l3 {self.bvis[0].name}")
        self.wait_next_hops(prefix, [])

        bvi = self.cli("create loopback interface").strip()
        port = self.cli("create loopback interface").strip()
        self.cli(f"set interface ip table {bvi} 101")
        self.cli(f"set interface l2 bridge {bvi} 11 bvi")
        self.cli(f"set interface l2 bridge {port} 10")
        self.cli(f"set interface state {port} up")
        self.cli(f"set bgp evpn segment {self.ESI} interface {port}")
        self.wait_next_hops(prefix, self.vteps[1:2])
        self.wait_for(lambda: self.segment(1), remark="segment")

        self.cli(f"delete loopback interface intfc {bvi}")
        self.cli(f"delete loopback interface intfc {port}")
        self.assertEqual(self.segment(0), {})
        self.wait_for(lambda: self.segment(1) == {}, remark="segment gone")
        self.wait_next_hops(prefix, [])
        self.assertNotIn(prefix, self.cli("show ip fib table 101"))

    def test_evpn_bad_segment(self):
        """EVPN settings which are refused"""
        for args in (
            f"segment 00:00:00:00:00:00:00:00:00:00 interface {self.pg0.name}",
            f"segment 00:11:22 interface {self.pg0.name}",
            f"segment 00:11:22:33:44:55:66:77:88:100 interface {self.pg0.name}",
            "vni 5 bridge-domain 50 network 10.0.0.0/8",
        ):
            try:
                self.vapi.cli(f"set bgp evpn {args}")
            except CliFailedCommandError:
                pass
            self.assertNotIn(self.pg0.name, self.vapi.cli("show bgp evpn segments"))
            self.assertEqual(self.show("vnis", 0), [], args)


@unittest.skipIf(
    "bgp" in config.excluded_plugins or "vxlan" in config.excluded_plugins,
    "Exclude BGP and VXLAN plugin tests",
)
class TestBGPEvpnYamlConfig(VppYamlTestCase):
    """the EVPN VNIs of the bgp key of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return f"""
bridges:
  bd1:
    id: 10
    members:
      - interface: lo0
interfaces:
  lo0: {{ type: loopback, state: up, mode: l2 }}
router:
  bgp:
    asn: {AS_A}
    router-id: {ID_A}
    evpn-vnis:
      - vni: 100
        bridge-domain: 10
      - vni: 200
        bridge-domain: 20
        local-address: 172.16.1.1
        rd: "65001:7"
        import-rts: ["rt:65001:1", "rt:65001:2"]
        export-rts: ["rt:65001:1"]
      - vni: 9000
        bridge-domain: 30
        l3: true
        redistribute: [connected, static]
        networks: [198.51.100.0/24, "2001:db8:5::/48"]
      - vni: 300
        bridge-domain: 10300
        arp-suppress: true
        rt-sets: [fabric]
    evpn-rt-sets:
      fabric: {{ import-rts: ["rt:*:300"], export-rts: ["rt:65001:300"] }}
    evpn-routes:
      - {{ vni: 100, mac: "02:00:00:00:00:c1", ip: 10.5.5.6, static: true }}
    evpn-duplicate-macs: {{ max-moves: 7, time: 90 }}
    limits: {{ ipv4-unicast: 500000, routes-per-vni: 1000, min-free-memory: 32 }}
    evpn-segments:
      - esi: "00:11:22:33:44:55:66:77:88:99"
        interface: lo0
        single-active: true
        df-algorithm: lowest-preference
        df-preference: 100
"""

    def test_yaml_evpn(self):
        """EVPN VNIs"""
        for i in range(50):
            rows = json.loads(self.vapi.cli("show bgp evpn vnis | json"))
            vnis = {r["vni"]: r for r in rows}
            if vnis[100]["state"] == "up":
                break
            self.virtual_sleep(0.2)

        self.assertEqual(sorted(vnis), [100, 200, 300, 9000])
        self.assertEqual(vnis[9000]["type"], "l3")
        s = json.loads(self.vapi.cli("show bgp evpn segments | json"))[0]
        self.assertEqual(s["segment"], "00:11:22:33:44:55:66:77:88:99")
        self.assertEqual(s["mode"], "single-active")
        self.assertEqual(vnis[100]["state"], "up")
        self.assertEqual(vnis[100]["local_address"], ID_A)
        self.assertEqual(vnis[100]["rd"], f"{ID_A}:100")
        self.assertEqual(vnis[100]["import_rts"], f"rt:{AS_A}:100")
        self.assertEqual(vnis[200]["state"], "no bridge domain")
        sets = json.loads(self.vapi.cli("show bgp evpn rt-sets | json"))
        self.assertEqual(
            sets,
            [
                {
                    "name": "fabric",
                    "import_rts": "rt:*:300",
                    "export_rts": "rt:65001:300",
                    "vnis": "300",
                }
            ],
        )
        r = json.loads(self.vapi.cli("show bgp evpn routes type 2 | json"))
        self.assertEqual(
            [x["prefix"] for x in r],
            [f"[2]:[{ID_A}:100]:[0]:[02:00:00:00:00:c1]:[10.5.5.6]"],
        )

        rows = json.loads(self.vapi.cli("show bgp limits | json"))
        limits = {r["limit"]: r.get("maximum") for r in rows}
        self.assertEqual(limits["ipv4-unicast"], 500000)
        self.assertEqual(limits["ipv6-unicast"], "none")
        self.assertEqual(limits["l2vpn-evpn"], 262144)
        self.assertEqual(limits["tunnels"], 8192)
        self.assertEqual(limits["min-free-memory"], 32)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
