#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import json
import re
import unittest

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_papi_provider import CliFailedCommandError
from test_pipe import VppPipe
from vpp_ip_route import VppIpTable, VppIpRoute, VppRoutePath, find_route
from vpp_yaml_testcase import VppYamlTestCase

AS_A = 65001
AS_B = 4200000001
AS_C = 65003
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
  bgp:
    asn: {AS_A}
    router-id: {ID_A}
    vrfs:
      blue: {{ asn: {AS_B}, router-id: {ID_B} }}
    policies:
      all:
        terms: [{{}}]
      out:
        terms:
          - {{ prefixes: [198.51.100.0/24], action: reject }}
          - {{ add-communities: ["65001:7"], med: 5 }}
    neighbors:
      - address: 172.16.2.1
        remote-as: {AS_B}
        local-address: 172.16.1.1
        import-policy: all
        export-policy: out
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
            sorted(r1), ["172.16.2.0/24", "192.0.2.0/24", "203.0.113.0/24"]
        )
        self.assertEqual(r1["172.16.2.0/24"]["from"], "local")
        self.assertEqual(r1["192.0.2.0/24"]["communities"], "65001:7")
        self.assertEqual(r1["192.0.2.0/24"]["med"], 5)
        self.assertEqual(r0["203.0.113.0/24"]["best"], "*")
        self.assertEqual(r0["172.16.2.0/24"]["med"], 9)
        self.assertEqual(r0["172.16.2.0/24"]["origin"], "incomplete")
        self.assertIn("bgp-ebgp", self.vapi.cli("show ip fib table 1 192.0.2.0/24"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
