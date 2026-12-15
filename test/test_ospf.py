#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import hashlib
import hmac
import ipaddress
import json
import socket
import struct
import unittest

from scapy.contrib.ospf import (
    OSPF_Area_Scope_Opaque_LSA,
    OSPF_DBDesc,
    OSPF_External_LSA,
    OSPF_Link_Scope_Opaque_LSA,
    OSPF_NSSA_External_LSA,
    OSPF_SummaryIP_LSA,
    OSPF_Hdr,
    OSPF_Hello,
    OSPF_Link,
    OSPF_LSA_Hdr,
    OSPF_LSAck,
    OSPF_LSReq,
    OSPF_LSReq_Item,
    OSPF_LSUpd,
    OSPF_Router_LSA,
    ospf_lsa_checksum,
)
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw
from scapy.layers.l2 import Ether

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_yaml_testcase import VppYamlTestCase

ALL_SPF_ROUTERS = "224.0.0.5"
ALL_SPF_ROUTERS_MAC = "01:00:5e:00:00:05"
VPP_ROUTER_ID = "10.0.0.1"
NBR_ROUTER_ID = "10.0.0.2"


def is_ospf_hello(p):
    return p.haslayer(OSPF_Hello)


@unittest.skipIf("ospf" in config.excluded_plugins, "Exclude OSPF plugin tests")
class TestOSPF(VppTestCase):
    """OSPF Test Case"""

    @classmethod
    def setUpClass(cls):
        super(TestOSPF, cls).setUpClass()
        cls.create_pg_interfaces(range(2))
        for i in cls.pg_interfaces:
            i.admin_up()
            i.config_ip4()

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.unconfig_ip4()
            i.admin_down()
        super(TestOSPF, cls).tearDownClass()

    def setUp(self):
        super(TestOSPF, self).setUp()
        # the neighbors are gone after an interface was down, or aged out
        for i in self.pg_interfaces:
            i.resolve_arp()
        # area and options of the neighbors on each interface
        self.area = {}
        self.options = {}
        self.vapi.cli(f"set ospf router-id {VPP_ROUTER_ID}")

    def tearDown(self):
        self.vapi.cli("delete ospf")
        super(TestOSPF, self).tearDown()

    def show(self, what):
        return json.loads(self.vapi.cli(f"show ospf {what} | json"))

    def wait_for(self, fn, timeout=10, remark="", keepalive=None):
        """Moves the clock of VPP until fn returns true, keepalive is an
        (interface, packet) sent every second meanwhile"""
        step = 0.2
        for i in range(int(timeout / step)):
            if keepalive and i % int(1 / step) == 0:
                self.send(*keepalive)
            v = fn()
            if v:
                return v
            self.virtual_sleep(step)
        self.fail(f"timed out waiting for {remark}")

    def nbr(self, router_id=NBR_ROUTER_ID):
        for n in self.show("neighbor"):
            if n["router_id"] == router_id:
                return n
        return None

    def nbr_state(self, router_id=NBR_ROUTER_ID):
        n = self.nbr(router_id)
        return n["state"] if n else None

    def if_info(self, itf):
        return self.show(f"interface {itf.name}")[0]

    def hello(self, itf, neighbors=None, dr="0.0.0.0", bdr="0.0.0.0", prio=1, **kw):
        return (
            Ether(src=itf.remote_mac, dst=ALL_SPF_ROUTERS_MAC)
            / IP(src=itf.remote_ip4, dst=ALL_SPF_ROUTERS, ttl=1, tos=0xC0)
            / OSPF_Hdr(src=kw.get("router_id", NBR_ROUTER_ID), area=self.itf_area(itf))
            / OSPF_Hello(
                mask="255.255.255.0",
                hellointerval=kw.get("hello_interval", 1),
                deadinterval=kw.get("dead_interval", 4),
                options=self.options.get(itf.name, "E"),
                prio=prio,
                router=dr,
                backup=bdr,
                neighbors=neighbors or [],
            )
        )

    def ospf(self, itf, payload, dst=None, router_id=NBR_ROUTER_ID):
        """an OSPF packet of the neighbor, unicast to VPP if no dst"""
        dst = dst or itf.local_ip4
        mac = ALL_SPF_ROUTERS_MAC if dst == ALL_SPF_ROUTERS else itf.local_mac
        return (
            Ether(src=itf.remote_mac, dst=mac)
            / IP(src=itf.remote_ip4, dst=dst, ttl=1, tos=0xC0)
            / OSPF_Hdr(src=router_id, area=self.itf_area(itf))
            / payload
        )

    def expect(self, itf, layer, timeout=3, match=None):
        """the next packet VPP sent with the layer, others are skipped"""

        def skip(p):
            if not p.haslayer(layer):
                return True
            return match is not None and not match(p)

        return itf.wait_for_packet(timeout, filter_out_fn=skip)

    def router_lsa(self, itf, router_id=NBR_ROUTER_ID, seq=0x80000001, age=1):
        net = itf.local_ip4.rsplit(".", 1)[0] + ".0"
        return OSPF_Router_LSA(
            age=age,
            options="E",
            id=router_id,
            adrouter=router_id,
            seq=seq,
            linklist=[OSPF_Link(id=net, data="255.255.255.0", type=3, metric=10)],
        )

    def lsa_header(self, lsa):
        return OSPF_LSA_Hdr(bytes(lsa)[:20])

    def exchange(self, itf, router_id=NBR_ROUTER_ID, lsas=None):
        """brings the adjacency with VPP to full, the neighbor is in state
        exstart, the lower router id is the slave"""
        lsas = lsas if lsas is not None else [self.router_lsa(itf, router_id)]
        headers = [self.lsa_header(l) for l in lsas]
        vpp_is_master = router_id < VPP_ROUTER_ID

        def dd(flags, seq, hdrs=None):
            return self.ospf(
                itf,
                OSPF_DBDesc(
                    mtu=1500,
                    options=self.options.get(itf.name, "E"),
                    dbdescr=flags,
                    ddseq=seq,
                    lsaheaders=hdrs or [],
                ),
                router_id=router_id,
            )

        first = self.expect(itf, OSPF_DBDesc)[OSPF_DBDesc]
        self.assertEqual(first.dbdescr, 0x7)
        self.assertEqual(first.lsaheaders, [])

        lsr = None
        if vpp_is_master:
            seq = first.ddseq
            self.send(itf, dd(0, seq, headers))
            while True:
                d = self.expect(itf, OSPF_DBDesc, match=lambda p: p.ddseq == seq + 1)
                d = d[OSPF_DBDesc]
                # the master asks for the LSAs as soon as it knows them
                if lsas and lsr is None:
                    lsr = self.expect(itf, OSPF_LSReq)
                seq = d.ddseq
                self.send(itf, dd(0, seq))
                if not d.dbdescr & 0x2:
                    break
        else:
            seq = 5000
            self.send(itf, dd(0x7, seq))
            d = self.expect(itf, OSPF_DBDesc, match=lambda p: p.ddseq == seq)
            self.assertEqual(d[OSPF_DBDesc].dbdescr & 0x5, 0)
            seq += 1
            self.send(itf, dd(0x1, seq, headers))
            d = self.expect(itf, OSPF_DBDesc, match=lambda p: p.ddseq == seq)
            self.assertEqual(d[OSPF_DBDesc].dbdescr, 0)

        if lsas:
            lsr = (lsr or self.expect(itf, OSPF_LSReq))[OSPF_LSReq]
            requested = sorted((r.type, r.id, r.adrouter) for r in lsr.requests)
            self.assertEqual(
                requested, sorted((h.type, h.id, h.adrouter) for h in headers)
            )
            self.send(
                itf, self.ospf(itf, OSPF_LSUpd(lsalist=lsas), router_id=router_id)
            )

        self.wait_for(lambda: self.nbr_state(router_id) == "full", remark="full")

    def db(self, type=None):
        return self.show("database" + (f" {type}" if type else ""))

    def db_find(self, type, ls_id, adv_router):
        for l in self.db(type):
            if l["ls_id"] == ls_id and l["adv_router"] == adv_router:
                return l
        return None

    def send(self, itf, pkts):
        itf.add_stream(pkts)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

    def capture_hello(self, itf, timeout=3):
        p = itf.wait_for_packet(timeout, filter_out_fn=lambda p: not is_ospf_hello(p))
        return p

    def itf_area(self, itf):
        return self.area.get(itf.name, "0.0.0.0")

    def enable(self, itf, extra="", dead=4, area="0.0.0.0"):
        self.area[itf.name] = area
        self.vapi.cli(
            f"set ospf interface {itf.name} area {area} hello-interval 1 "
            f"dead-interval {dead} {extra}"
        )

    def test_hello_tx(self):
        """OSPF sends hellos"""
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.enable(self.pg0, "cost 20 priority 5")

        p = self.capture_hello(self.pg0)
        self.assertEqual(p[Ether].dst, ALL_SPF_ROUTERS_MAC)
        self.assertEqual(p[IP].dst, ALL_SPF_ROUTERS)
        self.assertEqual(p[IP].src, self.pg0.local_ip4)
        self.assertEqual(p[IP].ttl, 1)
        self.assertEqual(p[IP].tos, 0xC0)
        self.assertEqual(p[OSPF_Hdr].src, VPP_ROUTER_ID)
        self.assertEqual(p[OSPF_Hdr].area, "0.0.0.0")
        self.assertEqual(p[OSPF_Hello].mask, "255.255.255.0")
        self.assertEqual(p[OSPF_Hello].hellointerval, 1)
        self.assertEqual(p[OSPF_Hello].deadinterval, 4)
        self.assertEqual(p[OSPF_Hello].prio, 5)
        self.assertEqual(p[OSPF_Hello].neighbors, [])

        # the checksum scapy computes has to match the one VPP sent
        chksum = p[OSPF_Hdr].chksum
        p[OSPF_Hdr].chksum = None
        self.assertEqual(OSPF_Hdr(bytes(p[OSPF_Hdr])).chksum, chksum)

        info = self.if_info(self.pg0)
        self.assertEqual(info["state"], "waiting")
        self.assertEqual(info["cost"], 20)

        self.vapi.cli(f"delete ospf interface {self.pg0.name}")
        self.assertEqual(self.show("interface"), [])

    def test_backup(self):
        """OSPF becomes BDR next to an existing DR"""
        self.enable(self.pg0)

        self.send(self.pg0, self.hello(self.pg0))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")

        # the hellos of VPP list the neighbor now, a hello captured before
        # it got the one of the neighbor does not
        self.pg_enable_capture(self.pg_interfaces)
        p = self.capture_hello(self.pg0)
        self.assertEqual(p[OSPF_Hello].neighbors, [NBR_ROUTER_ID])

        dr = self.pg0.remote_ip4
        self.send(self.pg0, self.hello(self.pg0, [VPP_ROUTER_ID], dr=dr))
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")

        info = self.if_info(self.pg0)
        self.assertEqual(info["state"], "backup")
        self.assertEqual(info["dr"], dr)
        self.assertEqual(info["bdr"], self.pg0.local_ip4)

        p = self.capture_hello(self.pg0)
        self.assertEqual(p[OSPF_Hello].router, dr)
        self.assertEqual(p[OSPF_Hello].backup, self.pg0.local_ip4)

    def test_dr(self):
        """OSPF becomes DR after the wait timer"""
        self.enable(self.pg0)
        self.send(self.pg0, self.hello(self.pg0, prio=0))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")
        hello = self.hello(self.pg0, [VPP_ROUTER_ID], prio=0)

        # the neighbor can not be DR, VPP is after the wait timer
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "dr",
            timeout=8,
            remark="dr",
            keepalive=(self.pg0, hello),
        )
        self.assertEqual(self.nbr_state(), "exstart")
        info = self.if_info(self.pg0)
        self.assertEqual(info["dr"], self.pg0.local_ip4)
        self.assertEqual(info["bdr"], "0.0.0.0")

        # without hellos the neighbor goes away after the dead interval
        self.wait_for(lambda: self.nbr_state() is None, timeout=8, remark="dead")

    def test_p2p(self):
        """OSPF on a point-to-point network"""
        self.enable(self.pg1, "network point-to-point")
        self.assertEqual(self.if_info(self.pg1)["state"], "point-to-point")
        self.send(self.pg1, self.hello(self.pg1, [VPP_ROUTER_ID]))
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")

    def unicast(self, itf, p):
        """the packet of the neighbor sent to VPP instead of a group"""
        p[Ether].dst = itf.local_mac
        p[IP].dst = itf.local_ip4
        return p

    def test_nbma(self):
        """OSPF on an NBMA network with a configured neighbor"""
        nbr = self.pg0.remote_ip4
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.vapi.cli(f"set ospf neighbor {nbr} priority 0")
        self.enable(
            self.pg0,
            "network non-broadcast poll-interval 1 retransmit-interval 1",
            dead=40,
        )
        self.assertEqual(self.if_info(self.pg0)["network"], "non-broadcast")
        self.assertEqual(
            [(n["address"], n["state"]) for n in self.show("neighbor")],
            [(nbr, "down")],
        )

        # a neighbor which can not become DR is polled by the DR
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "dr", timeout=45, remark="dr"
        )
        p = self.expect(self.pg0, OSPF_Hello, match=lambda p: p[IP].dst == nbr)
        self.assertEqual(p[Ether].dst, self.pg0.remote_mac)
        self.assertEqual(p[OSPF_Hello].router, self.pg0.local_ip4)

        hello = self.hello(self.pg0, [VPP_ROUTER_ID], prio=0, dead_interval=40)
        self.send(self.pg0, self.unicast(self.pg0, hello))
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")
        first = self.expect(self.pg0, OSPF_DBDesc)
        self.assertEqual(first[IP].dst, nbr)
        self.exchange(self.pg0)

        # the acknowledgement of a flooded LSA goes to the neighbor
        other = self.router_lsa(self.pg0, router_id="10.0.0.3")
        self.send(self.pg0, self.ospf(self.pg0, OSPF_LSUpd(lsalist=[other])))
        ack = self.expect(self.pg0, OSPF_LSAck, timeout=5)
        self.assertEqual(ack[IP].dst, nbr)

        # without hellos the neighbor is down again, and polled
        self.wait_for(lambda: self.nbr_state() == "down", timeout=45, remark="down")
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.expect(self.pg0, OSPF_Hello, match=lambda p: p[IP].dst == nbr)

        self.vapi.cli(f"delete ospf neighbor {nbr}")
        self.assertEqual(self.show("neighbor"), [])

    def test_p2mp(self):
        """OSPF on a point-to-multipoint network"""
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.enable(self.pg1, "network point-to-multipoint", dead=40)
        self.assertEqual(self.if_info(self.pg1)["state"], "point-to-point")
        p = self.capture_hello(self.pg1)
        self.assertEqual(p[IP].dst, ALL_SPF_ROUTERS)
        self.assertEqual(p[OSPF_Hello].router, "0.0.0.0")

        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, self.pg1.remote_ip4, "255.255.255.255", metric=0),
                self.link(3, "10.10.0.0", "255.255.0.0", metric=5),
            ],
        )
        hello = self.hello(self.pg1, [VPP_ROUTER_ID], dead_interval=40)
        self.send(self.pg1, hello)
        self.exchange(self.pg1, lsas=[nbr])

        r = self.wait_for(lambda: self.route("10.10.0.0/16"), remark="route")
        self.assertEqual(r["cost"], 15)
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        r = self.route(f"{self.pg1.remote_ip4}/32")
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        r = self.route(f"{self.pg1.local_ip4}/32")
        self.assertEqual(r["nexthops"], "connected")

        # the router LSA of VPP has a link to the neighbor and the address
        # of the interface, not its network
        def vpp_lsa(p):
            for l in p[OSPF_LSUpd].lsalist:
                if l.type == 1 and l.adrouter == VPP_ROUTER_ID:
                    if any(k.type == 1 for k in l.linklist):
                        return l
            return None

        p = self.expect(self.pg1, OSPF_LSUpd, match=vpp_lsa)
        links = sorted((k.type, k.id, k.data, k.metric) for k in vpp_lsa(p).linklist)
        self.assertEqual(
            links,
            [
                (1, NBR_ROUTER_ID, self.pg1.local_ip4, 10),
                (3, self.pg1.local_ip4, "255.255.255.255", 0),
            ],
        )

    def auth_digest(self, key, data, alg):
        """RFC 5709 section 3.3, the HMAC of the packet with Apad in place of
        the digest, a key longer than the digest is hashed first"""
        n = alg().digest_size
        if len(key) > n:
            key = alg(key).digest()
        apad = struct.pack("!I", 0x878FE1F3) * (n // 4)
        return hmac.new(key, data + apad, alg).digest()

    def signed(self, itf, body, key, key_id, seq, alg=hashlib.sha256, ptype=1):
        """an OSPF packet of the neighbor with cryptographic authentication"""
        body = bytes(body)
        hdr = struct.pack(
            "!BBH4s4sHHHBBI",
            2,
            ptype,
            24 + len(body),
            socket.inet_aton(NBR_ROUTER_ID),
            socket.inet_aton(self.itf_area(itf)),
            0,
            2,
            0,
            key_id,
            alg().digest_size,
            seq,
        )
        return (
            Ether(src=itf.remote_mac, dst=ALL_SPF_ROUTERS_MAC)
            / IP(src=itf.remote_ip4, dst=ALL_SPF_ROUTERS, ttl=1, tos=0xC0, proto=89)
            / Raw(hdr + body + self.auth_digest(key, hdr + body, alg))
        )

    def check_signed(self, p, key, key_id, alg):
        """the digest of a packet of VPP, returns its sequence number"""
        raw = bytes(p[IP].payload)
        length, csum, atype, key_id_rx, n, seq = struct.unpack(
            "!2xH8xHH2xBBI", raw[:24]
        )
        self.assertEqual((atype, key_id_rx, n, csum), (2, key_id, alg().digest_size, 0))
        self.assertEqual(len(raw), length + n)
        self.assertEqual(raw[length:], self.auth_digest(key, raw[:length], alg))
        return seq

    def test_auth_simple(self):
        """OSPF authenticates with a simple password"""
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.enable(self.pg1, "network point-to-point")
        self.vapi.cli(
            f"set ospf authentication interface {self.pg1.name} password secret"
        )
        self.assertEqual(self.if_info(self.pg1)["auth"], "simple")
        p = self.expect(self.pg1, OSPF_Hello, match=lambda p: p[OSPF_Hdr].authtype == 1)
        self.assertEqual(p[OSPF_Hdr].authdata.to_bytes(8, "big"), b"secret\0\0")

        hello = self.hello(self.pg1, [VPP_ROUTER_ID])
        hello[OSPF_Hdr].authtype = 1
        hello[OSPF_Hdr].authdata = int.from_bytes(b"wrong\0\0\0", "big")
        self.send(self.pg1, hello)
        self.virtual_sleep(0.5)
        self.assertIsNone(self.nbr_state())

        hello[OSPF_Hdr].authdata = int.from_bytes(b"secret\0\0", "big")
        self.send(self.pg1, hello)
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")

        self.vapi.cli(f"delete ospf authentication interface {self.pg1.name}")
        self.assertEqual(self.if_info(self.pg1)["auth"], "-")

    def test_auth_hmac(self):
        """OSPF authenticates with HMAC-SHA keys"""
        key = b"key-one"
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.enable(self.pg1, "network point-to-point")
        self.vapi.cli(
            f"set ospf authentication interface {self.pg1.name} key-id 1 "
            f"key {key.decode()}"
        )
        self.assertEqual(self.if_info(self.pg1)["auth"], "hmac-sha-256 key 1")
        p = self.expect(self.pg1, OSPF_Hello, match=lambda p: p[OSPF_Hdr].authtype == 2)
        seq = self.check_signed(p, key, 1, hashlib.sha256)

        # the sequence numbers grow
        p = self.expect(self.pg1, OSPF_Hello, match=lambda p: p[OSPF_Hdr].authtype == 2)
        self.assertGreater(self.check_signed(p, key, 1, hashlib.sha256), seq)

        body = self.hello(self.pg1)[OSPF_Hello]
        self.send(self.pg1, self.signed(self.pg1, body, b"other", 1, 100))
        self.virtual_sleep(0.5)
        self.assertIsNone(self.nbr_state())
        self.send(self.pg1, self.signed(self.pg1, body, key, 1, 100))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")

        # a packet with an older sequence number is a replay
        body = self.hello(self.pg1, [VPP_ROUTER_ID])[OSPF_Hello]
        self.send(self.pg1, self.signed(self.pg1, body, key, 1, 99))
        self.virtual_sleep(0.5)
        self.assertEqual(self.nbr_state(), "init")
        self.send(self.pg1, self.signed(self.pg1, body, key, 1, 101))
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")

        # a new key signs, a long one is hashed first, the old one is
        # still accepted
        long_key = b"k" * 60
        self.vapi.cli(
            f"set ospf authentication interface {self.pg1.name} key-id 2 "
            f"algorithm hmac-sha-384 key {long_key.decode()}"
        )
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        p = self.expect(
            self.pg1,
            OSPF_Hello,
            match=lambda p: p[OSPF_Hdr].authtype == 2 and bytes(p[IP].payload)[18] == 2,
        )
        self.check_signed(p, long_key, 2, hashlib.sha384)
        self.send(self.pg1, self.signed(self.pg1, body, key, 1, 102))
        self.virtual_sleep(0.5)
        self.assertEqual(self.nbr_state(), "exstart")

        self.vapi.cli(f"delete ospf authentication interface {self.pg1.name} key-id 2")
        self.assertEqual(self.if_info(self.pg1)["auth"], "hmac-sha-256 key 1")

    def test_mismatch(self):
        """OSPF ignores hellos with other parameters"""
        self.enable(self.pg0)
        self.send(
            self.pg0,
            [
                self.hello(self.pg0, hello_interval=2),
                self.hello(self.pg0, dead_interval=5),
                self.hello(self.pg0, router_id=VPP_ROUTER_ID),
            ],
        )
        self.virtual_sleep(0.5)
        self.assertEqual(self.show("neighbor"), [])

    def test_interface_down(self):
        """OSPF follows the state of the interface"""
        self.enable(self.pg0)
        self.send(self.pg0, self.hello(self.pg0))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")

        self.pg0.admin_down()
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "down", remark="interface down"
        )
        self.assertEqual(self.show("neighbor"), [])

        self.pg0.admin_up()
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "waiting",
            remark="interface up",
        )

    def test_mtu_change(self):
        """OSPF starts the adjacencies again with a new MTU"""
        self.full_p2p()
        l3 = self.vapi.sw_interface_dump(sw_if_index=self.pg1.sw_if_index)[0].mtu[0]
        hello = self.hello(self.pg1, [VPP_ROUTER_ID], dead_interval=40)

        # the neighbor rejects the database descriptions with a larger MTU
        # than its own, they have the new one
        self.vapi.cli(f"set interface mtu packet 1400 {self.pg1.name}")
        try:
            self.wait_for(
                lambda: self.nbr_state() == "exstart",
                remark="exstart",
                keepalive=(self.pg1, hello),
            )
            dd = self.expect(self.pg1, OSPF_DBDesc, timeout=6)[OSPF_DBDesc]
            self.assertEqual(dd.mtu, 1400)
        finally:
            self.vapi.cli(f"set interface mtu packet {l3} {self.pg1.name}")

    def check_lsa_checksums(self, lsu):
        for lsa in lsu[OSPF_LSUpd].lsalist:
            raw = bytes(lsa)
            self.assertEqual(int.from_bytes(ospf_lsa_checksum(raw), "big"), lsa.chksum)

    def test_exchange_slave(self):
        """OSPF database exchange as the slave"""
        self.full_p2p()

        # the router LSA of VPP now has the link to the neighbor
        def vpp_lsa(p):
            return any(
                l.type == 1
                and l.adrouter == VPP_ROUTER_ID
                and any(k.type == 1 for k in l.linklist)
                for l in p[OSPF_LSUpd].lsalist
            )

        # the new instance comes MinLSInterval after the first one, which is
        # retransmitted about then if it was flooded during the exchange
        self.virtual_sleep(5)
        lsu = self.expect(self.pg1, OSPF_LSUpd, match=vpp_lsa)
        self.check_lsa_checksums(lsu)
        r = [l for l in lsu[OSPF_LSUpd].lsalist if l.adrouter == VPP_ROUTER_ID][0]
        p2p = [l for l in r.linklist if l.type == 1]
        self.assertEqual(len(p2p), 1)
        self.assertEqual(p2p[0].id, NBR_ROUTER_ID)
        self.assertEqual(p2p[0].data, self.pg1.local_ip4)

        self.assertIsNotNone(self.db_find("router", NBR_ROUTER_ID, NBR_ROUTER_ID))
        self.assertIsNotNone(self.db_find("router", VPP_ROUTER_ID, VPP_ROUTER_ID))

    def test_exchange_master(self):
        """OSPF database exchange as the master"""
        nbr = "1.1.1.1"
        self.full_p2p(router_id=nbr)
        self.assertIsNotNone(self.db_find("router", nbr, nbr))

    def test_network_lsa(self):
        """OSPF DR originates the network LSA"""
        # the first DD packet goes out when VPP becomes DR, before the
        # capture of the exchange starts, the exchange gets the next one
        self.enable(self.pg0, "retransmit-interval 1")
        self.send(self.pg0, self.hello(self.pg0, prio=0))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")
        hello = self.hello(self.pg0, [VPP_ROUTER_ID], prio=0)
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "dr",
            timeout=8,
            remark="dr",
            keepalive=(self.pg0, hello),
        )
        self.send(self.pg0, hello)
        self.exchange(self.pg0)

        net = self.wait_for(
            lambda: self.db_find("network", self.pg0.local_ip4, VPP_ROUTER_ID),
            remark="network LSA",
            keepalive=(self.pg0, hello),
        )
        self.assertIsNotNone(net)
        out = self.vapi.cli("show ospf database network detail")
        self.assertIn(f"routers {VPP_ROUTER_ID} {NBR_ROUTER_ID}", out)

    def full_p2p(self, router_id=NBR_ROUTER_ID, lsas=None, area="0.0.0.0"):
        """a full adjacency which lasts, without hellos for 40 seconds"""
        self.enable(self.pg1, "network point-to-point", dead=40, area=area)
        hello = self.hello(
            self.pg1, [VPP_ROUTER_ID], router_id=router_id, dead_interval=40
        )
        self.send(self.pg1, hello)
        self.exchange(self.pg1, router_id=router_id, lsas=lsas)

    def full_dr(self, lsas=None):
        """a full adjacency on pg0 where VPP is the DR, it lasts without
        hellos for 40 seconds"""
        # the first DD packet goes out when VPP becomes DR, before the
        # capture of the exchange starts, the exchange gets the next one
        self.enable(self.pg0, "retransmit-interval 1", dead=40)
        self.send(self.pg0, self.hello(self.pg0, prio=0, dead_interval=40))
        self.wait_for(lambda: self.nbr_state() == "init", remark="init")
        hello = self.hello(self.pg0, [VPP_ROUTER_ID], prio=0, dead_interval=40)
        # the wait timer is the dead interval
        self.wait_for(
            lambda: self.if_info(self.pg0)["state"] == "dr",
            timeout=45,
            remark="dr",
            keepalive=(self.pg0, hello),
        )
        self.send(self.pg0, hello)
        self.exchange(self.pg0, lsas=lsas)

    def link(self, type, id, data, metric=10):
        return OSPF_Link(type=type, id=id, data=data, metric=metric)

    def lsa(self, router_id, links, options="E", flags=0):
        return OSPF_Router_LSA(
            age=1,
            options=options,
            flags=flags,
            id=router_id,
            adrouter=router_id,
            linklist=links,
        )

    def summary(self, prefix, adv_router, metric, options="E"):
        net, plen = prefix.split("/")
        mask = str(ipaddress.IPv4Network(prefix).netmask)
        return OSPF_SummaryIP_LSA(
            age=1,
            options=options,
            id=net,
            adrouter=adv_router,
            mask=mask,
            metric=metric,
        )

    def summaries(self, area):
        """the summary-LSAs VPP originates into the area, by link state
        id, with their mask and metric"""
        out = self.vapi.cli(f"show ospf database summary area {area} detail")
        res = {}
        lines = out.splitlines()
        for i, line in enumerate(lines):
            w = line.split()
            if w[:1] != ["summary"] or w[4] != VPP_ROUTER_ID or w[-1] == "3600":
                continue
            m = lines[i + 2].split()
            res[w[2]] = (m[1], int(m[3]))
        return res

    def externals(self):
        """the AS-external-LSAs VPP originates, by link state id, with their
        mask, metric, type and tag"""
        out = self.vapi.cli("show ospf database external detail")
        res = {}
        lines = out.splitlines()
        for i, line in enumerate(lines):
            w = line.split()
            if w[:1] != ["external"] or w[4] != VPP_ROUTER_ID or w[-1] == "3600":
                continue
            m = lines[i + 2].split()
            res[w[2]] = (m[1], int(m[3]), int(m[5]), int(m[9]))
        return res

    def external(self, prefix, metric, type=2, fwd="0.0.0.0"):
        net = prefix.split("/")[0]
        return OSPF_External_LSA(
            age=1,
            options="E",
            id=net,
            adrouter=NBR_ROUTER_ID,
            mask=str(ipaddress.IPv4Network(prefix).netmask),
            ebit=1 if type == 2 else 0,
            metric=metric,
            fwdaddr=fwd,
        )

    def route(self, prefix):
        for r in self.show("route"):
            if r["prefix"] == prefix:
                return r
        return None

    def check_forwarded(self, dst, itf):
        """a packet from pg0 to dst leaves on itf to its remote host"""
        p = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=dst)
            / UDP(sport=1234, dport=4321)
            / Raw(b"x" * 16)
        )
        self.send(self.pg0, p)
        rx = itf.wait_for_packet(
            3, filter_out_fn=lambda p: not (p.haslayer(UDP) and p[IP].dst == dst)
        )
        self.assertEqual(rx[Ether].dst, itf.remote_mac)

    def test_flood_and_flush(self):
        """OSPF installs, acknowledges and flushes LSAs"""
        self.full_p2p()
        other = self.router_lsa(self.pg1, router_id="10.0.0.3")
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[other])))
        ack = self.expect(self.pg1, OSPF_LSAck, timeout=5)
        self.assertIn(
            ("10.0.0.3", 0x80000001),
            [(h.id, h.seq) for h in ack[OSPF_LSAck].lsaheaders],
        )
        self.assertIsNotNone(self.db_find("router", "10.0.0.3", "10.0.0.3"))

        # the same LSA again is acknowledged directly
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[other])))
        ack = self.expect(
            self.pg1, OSPF_LSAck, match=lambda p: p[IP].dst == self.pg1.remote_ip4
        )

        flush = self.router_lsa(self.pg1, router_id="10.0.0.3", age=3600)
        # a new instance is accepted MinLSArrival after the last one
        self.virtual_sleep(1)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[flush])))
        self.wait_for(
            lambda: self.db_find("router", "10.0.0.3", "10.0.0.3") is None,
            remark="flush",
        )

    def test_own_lsa(self):
        """OSPF takes over the sequence number of its own LSA"""
        self.full_p2p()
        own = self.router_lsa(self.pg1, router_id=VPP_ROUTER_ID, seq=0x80000100)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[own])))
        self.wait_for(
            lambda: self.db_find("router", VPP_ROUTER_ID, VPP_ROUTER_ID)["seq"]
            == "0x80000101",
            remark="new instance",
        )

    def test_bad_ls_request(self):
        """OSPF restarts the exchange after a request of an unknown LSA"""
        self.full_p2p()
        req = OSPF_LSReq(
            requests=[OSPF_LSReq_Item(type=1, id="9.9.9.9", adrouter="9.9.9.9")]
        )
        self.send(self.pg1, self.ospf(self.pg1, req))
        self.wait_for(lambda: self.nbr_state() == "exstart", remark="exstart")

    def test_route_p2p(self):
        """OSPF installs the routes of a point-to-point neighbor"""
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "172.16.2.0", "255.255.255.0"),
                self.link(3, "10.10.0.0", "255.255.0.0", metric=5),
            ],
        )
        self.full_p2p(lsas=[nbr])

        # the new router LSA of VPP with the link to the neighbor comes
        # MinLSInterval after the first one
        r = self.wait_for(lambda: self.route("10.10.0.0/16"), remark="route")
        self.assertEqual(r["cost"], 15)
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        self.assertEqual(self.route("172.16.2.0/24")["nexthops"], "connected")
        self.check_forwarded("10.10.1.1", self.pg1)

        flush = self.lsa(NBR_ROUTER_ID, nbr.linklist)
        flush.age = 3600
        flush.seq = 0x80000002
        # a new instance is accepted MinLSArrival after the last one
        self.virtual_sleep(1)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[flush])))
        self.wait_for(lambda: self.route("10.10.0.0/16") is None, remark="withdraw")
        fib = self.vapi.cli("show ip fib 10.10.0.0/16")
        self.assertNotIn("10.10.0.0/16", fib)

    def test_route_transit(self):
        """OSPF installs the routes behind a transit network"""
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(2, self.pg0.local_ip4, self.pg0.remote_ip4),
                self.link(1, "10.0.0.3", "10.99.0.2", metric=1),
                self.link(3, "10.20.0.0", "255.255.0.0", metric=1),
            ],
        )
        far = self.lsa(
            "10.0.0.3",
            [
                self.link(1, NBR_ROUTER_ID, "10.99.0.3", metric=1),
                self.link(3, "10.30.0.0", "255.255.0.0", metric=1),
            ],
        )
        self.full_dr(lsas=[nbr, far])

        via = f"{self.pg0.remote_ip4} {self.pg0.name}"
        r = self.wait_for(lambda: self.route("10.30.0.0/16"), remark="route")
        self.assertEqual(r["cost"], 12)
        self.assertEqual(r["nexthops"], via)
        r = self.route("10.20.0.0/16")
        self.assertEqual(r["cost"], 11)
        self.assertEqual(r["nexthops"], via)
        self.assertEqual(self.route("172.16.1.0/24")["nexthops"], "connected")
        self.check_forwarded("10.30.1.1", self.pg0)

    def test_route_ecmp(self):
        """OSPF installs routes of equal cost over two neighbors"""
        a = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(2, self.pg0.local_ip4, self.pg0.remote_ip4),
                self.link(3, "10.40.0.0", "255.255.0.0", metric=1),
            ],
        )
        b = self.lsa(
            "10.0.0.3",
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "10.40.0.0", "255.255.0.0", metric=1),
            ],
        )
        self.full_dr(lsas=[a])
        self.full_p2p(router_id="10.0.0.3", lsas=[b])

        r = self.wait_for(
            lambda: (r := self.route("10.40.0.0/16")) and "," in r["nexthops"] and r,
            remark="two next hops",
        )
        self.assertEqual(r["cost"], 11)
        self.assertEqual(
            sorted(r["nexthops"].split(", ")),
            sorted(
                [
                    f"{self.pg0.remote_ip4} {self.pg0.name}",
                    f"{self.pg1.remote_ip4} {self.pg1.name}",
                ]
            ),
        )

    def test_abr_summaries(self):
        """OSPF area border router describes each area to the other"""
        self.enable(self.pg0)
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "172.16.2.0", "255.255.255.0"),
                self.link(3, "10.10.0.0", "255.255.0.0", metric=5),
            ],
        )
        self.full_p2p(lsas=[nbr], area="0.0.0.1")

        mask16, mask24 = "255.255.0.0", "255.255.255.0"
        self.wait_for(
            lambda: self.summaries("0.0.0.0")
            == {"10.10.0.0": (mask16, 15), "172.16.2.0": (mask24, 10)},
            remark="summaries in the backbone",
        )
        self.assertEqual(self.summaries("0.0.0.1"), {"172.16.1.0": (mask24, 10)})
        out = self.vapi.cli("show ospf database router area 0.0.0.1 detail")
        self.assertIn("flags B", out)

        # the network goes away, so does its summary
        flush = self.lsa(NBR_ROUTER_ID, nbr.linklist[:2])
        flush.seq = 0x80000002
        # a new instance is accepted MinLSArrival after the last one
        self.virtual_sleep(1)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[flush])))
        self.wait_for(
            lambda: "10.10.0.0" not in self.summaries("0.0.0.0"), remark="flush"
        )

    def test_abr_range(self):
        """OSPF area border router advertises a range instead of its networks"""
        self.vapi.cli("set ospf area 1 range 10.10.0.0/15")
        self.enable(self.pg0)
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "10.10.0.0", "255.255.0.0", metric=5),
                self.link(3, "10.11.0.0", "255.255.0.0", metric=7),
            ],
        )
        self.full_p2p(lsas=[nbr], area="0.0.0.1")

        # the cost of the range is the largest one of its networks
        self.wait_for(
            lambda: self.summaries("0.0.0.0").get("10.10.0.0") == ("255.254.0.0", 17),
            remark="range",
        )
        self.assertNotIn("10.11.0.0", self.summaries("0.0.0.0"))

        self.vapi.cli("set ospf area 1 range 10.10.0.0/15 not-advertise")
        self.wait_for(
            lambda: "10.10.0.0" not in self.summaries("0.0.0.0"),
            remark="not advertised",
        )
        self.vapi.cli("delete ospf area 1 range 10.10.0.0/15")
        self.wait_for(
            lambda: self.summaries("0.0.0.0").get("10.11.0.0") == ("255.255.0.0", 17),
            remark="networks without the range",
        )

    def test_abr_stub(self):
        """OSPF area border router advertises a default route into a stub area"""
        self.vapi.cli("set ospf area 1 stub")
        self.enable(self.pg0)

        # a neighbor which wants AS-external-LSAs does not fit
        self.enable(self.pg1, "network point-to-point", area="0.0.0.1")
        self.send(self.pg1, self.hello(self.pg1))
        self.virtual_sleep(0.5)
        self.assertIsNone(self.nbr_state())

        self.options[self.pg1.name] = ""
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4)],
            options="",
        )
        self.full_p2p(lsas=[nbr], area="0.0.0.1")
        self.wait_for(
            lambda: self.summaries("0.0.0.1")
            == {
                "0.0.0.0": ("0.0.0.0", 1),
                "172.16.1.0": ("255.255.255.0", 10),
            },
            remark="default route and summary",
        )

        # only the default route goes into a totally stubby area
        self.vapi.cli("set ospf area 1 stub no-summary default-cost 5")
        self.wait_for(
            lambda: self.summaries("0.0.0.1") == {"0.0.0.0": ("0.0.0.0", 5)},
            remark="default route only",
        )

    def test_route_inter_area(self):
        """OSPF installs the routes of summary-LSAs"""
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "10.60.0.0", "255.255.0.0", metric=20),
            ],
            flags="B",
        )
        summaries = [
            self.summary("10.50.0.0/16", NBR_ROUTER_ID, 7),
            self.summary("10.60.0.0/16", NBR_ROUTER_ID, 1),
        ]
        self.full_p2p(lsas=[nbr] + summaries)

        r = self.wait_for(lambda: self.route("10.50.0.0/16"), remark="route")
        self.assertEqual(r["type"], "inter-area")
        self.assertEqual(r["cost"], 17)
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        self.check_forwarded("10.50.1.1", self.pg1)

        # an intra-area route wins, even if it costs more
        r = self.route("10.60.0.0/16")
        self.assertEqual(r["type"], "intra-area")
        self.assertEqual(r["cost"], 30)

    def test_virtual_link(self):
        """OSPF virtual link through a transit area"""
        self.enable(self.pg0, area="0.0.0.2")
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4)],
            flags="B",
        )
        self.full_p2p(lsas=[nbr], area="0.0.0.1")
        self.vapi.cli(
            f"set ospf area 1 virtual-link {NBR_ROUTER_ID} hello-interval 1 "
            "dead-interval 40"
        )

        # the link comes up when the routing table calculation of the
        # transit area finds the other end, after the router-LSA of VPP
        # with its link to the neighbor
        vlink = f"vlink-{NBR_ROUTER_ID}"
        self.wait_for(
            lambda: any(
                i["interface"] == vlink and i["state"] == "point-to-point"
                for i in self.show("interface")
            ),
            remark="virtual link up",
        )

        # the hellos go to the address of the other end, through the
        # transit area
        p = self.expect(
            self.pg1,
            OSPF_Hello,
            match=lambda p: p[OSPF_Hdr].area == "0.0.0.0",
        )
        self.assertEqual(p[IP].dst, self.pg1.remote_ip4)
        self.assertEqual(p[IP].ttl, 64)
        self.assertEqual(p[OSPF_Hello].mask, "0.0.0.0")

        # the backbone part of the other end, a network beyond it
        self.area[self.pg1.name] = "0.0.0.0"
        backbone = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(4, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "10.70.0.0", "255.255.0.0", metric=5),
            ],
            flags="B",
        )
        hello = self.hello(self.pg1, [VPP_ROUTER_ID], dead_interval=40)
        hello[IP].dst = self.pg1.local_ip4
        hello[Ether].dst = self.pg1.local_mac
        self.send(self.pg1, hello)
        self.exchange(self.pg1, lsas=[backbone])

        # the router-LSA of the transit area waits for MinLSInterval
        self.wait_for(
            lambda: "flags B V"
            in self.vapi.cli("show ospf database router area 0.0.0.1 detail"),
            remark="V bit",
        )

        # the cost of the virtual link is the one of the path through the
        # transit area
        r = self.wait_for(lambda: self.route("10.70.0.0/16"), remark="route")
        self.assertEqual(r["area"], "0.0.0.0")
        self.assertEqual(r["cost"], 15)
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        self.check_forwarded("10.70.1.1", self.pg1)

        # the backbone network is not described back into the transit area
        self.assertNotIn("10.70.0.0", self.summaries("0.0.0.1"))
        self.assertIn("10.70.0.0", self.summaries("0.0.0.2"))

        self.vapi.cli(f"delete ospf area 1 virtual-link {NBR_ROUTER_ID}")
        self.wait_for(lambda: self.route("10.70.0.0/16") is None, remark="gone")

    def test_asbr_external(self):
        """OSPF AS boundary router describes the configured networks"""
        self.vapi.cli("set ospf external 10.80.0.0/16 metric 30 type 1 tag 7")
        self.vapi.cli("set ospf external 10.81.0.0/16")
        self.full_p2p()

        mask = "255.255.0.0"
        self.wait_for(
            lambda: self.externals()
            == {"10.80.0.0": (mask, 30, 1, 7), "10.81.0.0": (mask, 20, 2, 0)},
            remark="external LSAs",
        )
        self.assertEqual(self.show("")[0]["border"], "asbr")
        self.wait_for(
            lambda: "flags E " in self.vapi.cli(f"show ospf database router detail"),
            remark="E bit",
        )

        self.vapi.cli("delete ospf external 10.81.0.0/16")
        self.wait_for(lambda: list(self.externals()) == ["10.80.0.0"], remark="flushed")

    def test_asbr_redistribute(self):
        """OSPF AS boundary router describes the routes of the FIB"""
        self.full_p2p()
        self.vapi.cli(f"ip route add 10.90.0.0/16 via {self.pg0.remote_ip4}")
        self.vapi.cli("set ospf redistribute static metric 40")
        self.wait_for(
            lambda: self.externals().get("10.90.0.0") == ("255.255.0.0", 40, 2, 0),
            remark="static route",
        )

        # the network of pg1 is in the router-LSA, the one of pg0 is not
        self.vapi.cli("set ospf redistribute connected type 1")
        self.wait_for(
            lambda: self.externals().get("172.16.1.0") == ("255.255.255.0", 20, 1, 0),
            remark="connected network",
        )
        self.assertNotIn("172.16.2.0", self.externals())

        # the FIB is walked again later
        self.vapi.cli(f"ip route del 10.90.0.0/16 via {self.pg0.remote_ip4}")
        self.wait_for(
            lambda: "10.90.0.0" not in self.externals(), remark="route deleted"
        )

        self.vapi.cli("delete ospf redistribute connected")
        self.vapi.cli("delete ospf redistribute static")
        self.wait_for(lambda: self.externals() == {}, remark="nothing redistributed")
        self.assertEqual(self.show("")[0]["border"], "-")

    def test_route_external(self):
        """OSPF installs the routes of AS-external-LSAs"""
        self.enable(self.pg0)
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4)],
            flags="E",
        )
        externals = [
            self.external("10.100.0.0/16", 50),
            self.external("10.101.0.0/16", 5, type=1),
            self.external("10.102.0.0/16", 20, fwd=self.pg0.remote_ip4),
        ]
        self.full_p2p(lsas=[nbr] + externals)

        r = self.wait_for(lambda: self.route("10.100.0.0/16"), remark="type 2")
        self.assertEqual(r["type"], "external-2")
        self.assertEqual(r["cost"], 50)
        self.assertEqual(r["area"], "-")
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")
        self.check_forwarded("10.100.1.1", self.pg1)

        # a type 1 metric adds to the cost of the path to the ASBR
        r = self.route("10.101.0.0/16")
        self.assertEqual(r["type"], "external-1")
        self.assertEqual(r["cost"], 15)

        # the traffic goes to the forwarding address
        r = self.route("10.102.0.0/16")
        self.assertEqual(r["nexthops"], f"{self.pg0.remote_ip4} {self.pg0.name}")

    def test_abr_asbr_summary(self):
        """OSPF area border router describes an AS boundary router"""
        self.enable(self.pg0)
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4)],
            flags="E",
        )
        self.full_p2p(lsas=[nbr, self.external("10.100.0.0/16", 50)], area="0.0.0.1")
        self.wait_for(
            lambda: self.db_find("asbr-summary", NBR_ROUTER_ID, VPP_ROUTER_ID),
            remark="asbr-summary",
        )
        out = self.vapi.cli("show ospf database asbr-summary area 0.0.0.0 detail")
        self.assertIn("metric 10", out)

    def opaque(self, cls, opaque_type, opaque_id, router_id, data):
        return cls(
            age=1,
            options="E",
            id=str(ipaddress.IPv4Address(opaque_type << 24 | opaque_id)),
            adrouter=router_id,
            data=data,
        )

    def test_opaque(self):
        """OSPF floods opaque LSAs only to the neighbors which know them"""
        self.full_dr()
        self.options[self.pg1.name] = "E+O"
        self.full_p2p(router_id="10.0.0.3")

        lsas = [
            self.opaque(OSPF_Area_Scope_Opaque_LSA, 1, 1, "10.0.0.3", b"\0\1\0\4abcd"),
            self.opaque(OSPF_Link_Scope_Opaque_LSA, 4, 1, "10.0.0.3", b"\0\1\0\4efgh"),
        ]
        self.send(
            self.pg1,
            self.ospf(self.pg1, OSPF_LSUpd(lsalist=lsas), router_id="10.0.0.3"),
        )
        self.wait_for(
            lambda: self.db_find("opaque-area", "1.0.0.1", "10.0.0.3"),
            remark="opaque LSA",
        )
        self.assertIsNotNone(self.db_find("opaque-link", "4.0.0.1", "10.0.0.3"))
        out = self.vapi.cli("show ospf database opaque-area detail")
        self.assertIn("opaque-type 1 opaque-id 1", out)

        # the neighbor on pg0 did not set the O bit
        def not_opaque(p):
            return not (
                p.haslayer(OSPF_LSUpd)
                and any(l.type in (9, 10, 11) for l in p[OSPF_LSUpd].lsalist)
            )

        self.pg0.assert_nothing_captured(timeout=2, filter_out_fn=not_opaque)

    def grace_lsa(self, period, reason, age=1, seq=0x80000001):
        tlvs = struct.pack("!HHI", 1, 4, period) + struct.pack("!HHB3x", 2, 1, reason)
        return OSPF_Link_Scope_Opaque_LSA(
            age=age,
            options="E",
            id="3.0.0.0",
            adrouter=NBR_ROUTER_ID,
            seq=seq,
            data=tlvs,
        )

    def gr_full(self):
        """a full adjacency on pg1 which acknowledged the LSAs of VPP, a
        change waiting for the neighbor ends the help"""
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [
                self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4),
                self.link(3, "10.130.0.0", "255.255.0.0"),
            ],
        )
        self.options[self.pg1.name] = "E+O"
        self.full_p2p(lsas=[nbr])
        self.wait_for(lambda: self.route("10.130.0.0/16"), remark="route")
        # the router-LSA of VPP may have been flooded during the exchange,
        # before it listed the neighbor, the instance with the neighbor is
        # the one which must be acknowledged
        seq = int(self.db_find("router", VPP_ROUTER_ID, VPP_ROUTER_ID)["seq"], 16)

        def own(p):
            return any(
                l.type == 1 and l.adrouter == VPP_ROUTER_ID and l.seq == seq
                for l in p[OSPF_LSUpd].lsalist
            )

        lsu = self.expect(self.pg1, OSPF_LSUpd, timeout=7, match=own)[OSPF_LSUpd]
        ack = OSPF_LSAck(lsaheaders=[self.lsa_header(l) for l in lsu.lsalist])
        self.send(self.pg1, self.ospf(self.pg1, ack))

    def test_gr_helper(self):
        """OSPF keeps a restarting neighbor fully adjacent"""
        self.gr_full()
        grace = self.grace_lsa(120, 1)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[grace])))
        self.wait_for(
            lambda: self.nbr()["restart"] == "software-restart", remark="helper"
        )

        # the neighbor forgot VPP and is silent for longer than the dead
        # interval
        self.send(self.pg1, self.hello(self.pg1, dead_interval=40))
        self.virtual_sleep(45)
        self.assertEqual(self.nbr_state(), "full")
        self.assertIsNotNone(self.route("10.130.0.0/16"))
        out = self.vapi.cli("show ospf database router detail")
        self.assertIn(f"point-to-point id {NBR_ROUTER_ID}", out)

        # it is back and flushes its grace-LSA
        self.send(self.pg1, self.hello(self.pg1, [VPP_ROUTER_ID], dead_interval=40))
        flush = self.grace_lsa(120, 1, age=3600, seq=0x80000002)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[flush])))
        self.wait_for(lambda: self.nbr()["restart"] == "-", remark="help ended")
        self.assertEqual(self.nbr_state(), "full")

    def test_gr_helper_timeout(self):
        """OSPF drops a restarting neighbor which is not back in time"""
        self.gr_full()
        grace = self.grace_lsa(50, 2)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[grace])))
        self.wait_for(
            lambda: self.nbr()["restart"] == "software-reload", remark="helper"
        )
        self.virtual_sleep(45)
        self.assertEqual(self.nbr_state(), "full")
        self.wait_for(lambda: self.nbr_state() is None, remark="neighbor gone")
        self.wait_for(lambda: self.route("10.130.0.0/16") is None, remark="withdraw")

    def test_gr_helper_planned_only(self):
        """OSPF helps only planned restarts if configured to"""
        self.vapi.cli("set ospf graceful-restart planned-only")
        self.assertEqual(self.show("")[0]["gr_helper"], "strict planned-only")
        self.gr_full()
        grace = self.grace_lsa(120, 0)
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[grace])))
        self.wait_for(
            lambda: self.db_find("opaque-link", "3.0.0.0", NBR_ROUTER_ID),
            remark="grace-LSA",
        )
        self.assertEqual(self.nbr()["restart"], "-")

    def nssa_lsa(self, prefix, metric, adv_router, fwd, options="NP"):
        return OSPF_NSSA_External_LSA(
            age=1,
            options=options,
            id=prefix.split("/")[0],
            adrouter=adv_router,
            mask=str(ipaddress.IPv4Network(prefix).netmask),
            ebit=1,
            metric=metric,
            fwdaddr=fwd,
        )

    def test_nssa(self):
        """OSPF NSSA border router installs and translates NSSA-LSAs"""
        self.vapi.cli("set ospf area 1 nssa")
        self.enable(self.pg0)
        self.options[self.pg1.name] = "NP"
        nbr = self.lsa(
            NBR_ROUTER_ID,
            [self.link(1, VPP_ROUTER_ID, self.pg1.remote_ip4)],
            options="",
            flags="E",
        )
        t7 = self.nssa_lsa("10.110.0.0/16", 20, NBR_ROUTER_ID, self.pg1.remote_ip4)
        self.full_p2p(lsas=[nbr, t7], area="0.0.0.1")

        r = self.wait_for(lambda: self.route("10.110.0.0/16"), remark="route")
        self.assertEqual(r["type"], "external-2")
        self.assertEqual(r["cost"], 20)
        self.assertEqual(r["nexthops"], f"{self.pg1.remote_ip4} {self.pg1.name}")

        # the only NSSA border router is the translator
        self.wait_for(
            lambda: self.externals().get("10.110.0.0") == ("255.255.0.0", 20, 2, 0),
            remark="translated",
        )
        out = self.vapi.cli("show ospf database external detail")
        self.assertIn(f"forwarding-address {self.pg1.remote_ip4}", out)
        area = {a["area"]: a for a in self.show("area")}["0.0.0.1"]
        self.assertEqual(
            area["type"], "nssa default-cost 1 translate candidate translating"
        )

        # the networks of VPP go into the NSSA too, without the P bit, VPP
        # describes them itself in AS-external-LSAs
        self.vapi.cli("set ospf external 10.120.0.0/16 metric 30")
        lsa = self.wait_for(
            lambda: self.db_find("nssa-external", "10.120.0.0", VPP_ROUTER_ID),
            remark="NSSA-LSA",
        )
        self.assertEqual(lsa["area"], "0.0.0.1")
        self.assertIn("10.120.0.0", self.externals())

        self.vapi.cli("set ospf area 1 nssa default-originate")
        self.wait_for(
            lambda: self.db_find("nssa-external", "0.0.0.0", VPP_ROUTER_ID),
            remark="default route",
        )

        # only the default route goes into a totally stubby NSSA
        self.vapi.cli("set ospf area 1 nssa no-summary default-cost 5")
        self.wait_for(
            lambda: self.summaries("0.0.0.1") == {"0.0.0.0": ("0.0.0.0", 5)},
            remark="default summary",
        )

        # the NSSA-LSA goes, so does its translation
        flush = self.nssa_lsa("10.110.0.0/16", 20, NBR_ROUTER_ID, self.pg1.remote_ip4)
        flush.age = 3600
        flush.seq = 0x80000002
        self.send(self.pg1, self.ospf(self.pg1, OSPF_LSUpd(lsalist=[flush])))
        self.wait_for(
            lambda: "10.110.0.0" not in self.externals(), remark="translation gone"
        )


@unittest.skipIf("ospf" in config.excluded_plugins, "Exclude OSPF plugin tests")
class TestOSPFYamlConfig(VppYamlTestCase):
    """the ospf key of the router section of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
interfaces:
  lo0: { type: loopback, state: up, ip4: { address: 10.1.0.1/24 } }
  lo1: { type: loopback, state: up, ip4: { address: 172.16.1.1/24 } }
  lo2:
    type: loopback
    state: up
    vrf: blue
    ip4: { address: 10.5.0.1/24 }
  lo3: { type: loopback, state: up, ip4: { address: 10.2.0.1/24 } }
router:
  vrfs:
    blue:
      table-id: 5
      ip4:
        ospf:
          router-id: 10.0.0.5
          graceful-restart: { strict-lsa-checking: false, planned-only: true }
          interfaces:
            lo2: { area: 0.0.0.0, network: point-to-point, passive: true }
  ip4:
    static:
      198.51.100.0/24: { action: drop }
    ospf:
      router-id: 10.0.0.1
      interfaces:
        lo0:
          area: 0
          cost: 20
          priority: 5
          hello-interval: 5
          network: non-broadcast
          poll-interval: 30
          authentication: { password: secret }
        lo1: { area: 1, network: point-to-multipoint }
        lo3: { area: 2 }
      neighbors:
        10.1.0.9: { priority: 0 }
      areas:
        1:
          ranges:
            172.16.0.0/16: { cost: 30 }
          virtual-links:
            10.0.0.9:
              hello-interval: 2
              authentication:
                keys:
                  1: { key: one }
                  2: { algorithm: hmac-sha-512, key: two }
        0.0.0.2: { stub: true, no-summary: true, default-cost: 7 }
        4: { nssa: true, default-originate: true, translate: always }
      externals:
        192.0.2.0/24: { metric: 50, type: 1, tag: 7 }
      redistribute:
        static: { metric: 30 }
"""

    def show(self, what):
        return json.loads(self.vapi.cli(f"show ospf {what} | json"))

    def test_yaml_config(self):
        """instances, interfaces, areas and external networks"""
        inst = {i["vrf"]: i for i in self.show("")}
        self.assertEqual(inst[0]["router_id"], "10.0.0.1")
        self.assertEqual(inst[5]["router_id"], "10.0.0.5")

        intf = {i["interface"]: i for i in self.show("interface")}
        self.assertEqual(intf["lo0"]["area"], "0.0.0.0")
        self.assertEqual(intf["lo0"]["cost"], 20)
        self.assertEqual(intf["lo0"]["priority"], 5)
        self.assertEqual(intf["lo0"]["hello"], 5)
        self.assertEqual(intf["lo0"]["dead"], 20)
        self.assertEqual(intf["lo1"]["area"], "0.0.0.1")
        self.assertEqual(intf["lo2"]["vrf"], 5)
        self.assertEqual(intf["lo2"]["network"], "point-to-point")
        self.assertEqual(intf["lo3"]["area"], "0.0.0.2")
        self.assertEqual(intf["vlink-10.0.0.9"]["hello"], 2)
        self.assertEqual(intf["vlink-10.0.0.9"]["dead"], 8)
        self.assertEqual(intf["vlink-10.0.0.9"]["auth"], "hmac-sha-512 key 2")
        self.assertEqual(intf["lo0"]["network"], "non-broadcast")
        self.assertEqual(intf["lo0"]["auth"], "simple")
        self.assertEqual(intf["lo1"]["network"], "point-to-multipoint")
        nbrs = [(n["address"], n["state"]) for n in self.show("neighbor")]
        self.assertEqual(nbrs, [("10.1.0.9", "down")])

        # a range is active once the SPF, which runs after a delay, found an
        # intra-area route in it
        for _ in range(20):
            areas = {(a["vrf"], a["area"]): a for a in self.show("area")}
            if areas[0, "0.0.0.1"]["ranges"].endswith(" active"):
                break
            self.virtual_sleep(0.1)
        self.assertEqual(areas[0, "0.0.0.1"]["ranges"], "172.16.0.0/16 cost 30 active")
        self.assertEqual(areas[0, "0.0.0.2"]["type"], "stub no-summary default-cost 7")
        self.assertTrue(
            areas[0, "0.0.0.4"]["type"].startswith(
                "nssa default-originate default-cost 1 translate always"
            )
        )
        gr = {i["vrf"]: i["gr_helper"] for i in self.show("")}
        self.assertEqual(gr, {0: "strict", 5: "no-strict-lsa-checking planned-only"})

        # the AS-external-LSAs come after the delay of a configuration change
        for i in range(50):
            ext = self.vapi.cli("show ospf database external detail")
            if "198.51.100.0" in ext:
                break
            self.virtual_sleep(0.2)
        self.assertIn("metric 50 type 1", ext)
        self.assertIn("tag 7", ext)
        self.assertIn("metric 30 type 2", ext)
        self.assertEqual({i["vrf"]: i["border"] for i in self.show("")}[0], "abr asbr")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
