#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import hashlib
import hmac
import ipaddress
import json
import struct
import unittest

from scapy.layers.l2 import Dot3, LLC
from scapy.packet import Raw
from scapy.utils import fletcher16_checkbytes

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_pg_interface import CaptureTimeoutError
from vpp_yaml_testcase import VppYamlTestCase

ALL_L1_ISS = "01:80:c2:00:00:14"
ALL_L2_ISS = "01:80:c2:00:00:15"
ALL_ISS = "09:00:2b:00:00:05"
AREA = bytes.fromhex("490001")
VPP_SYSID = bytes.fromhex("000000000001")
NBR_SYSID = bytes.fromhex("000000000002")
VPP_NET = "49.0001.0000.0000.0001.00"

L1_LAN_IIH, L2_LAN_IIH, P2P_IIH = 15, 16, 17
L1_LSP, L2_LSP = 18, 20
L1_CSNP, L2_CSNP, L1_PSNP, L2_PSNP = 24, 25, 26, 27

HDR_LEN = {15: 27, 16: 27, 17: 20, 18: 27, 20: 27, 24: 33, 25: 33, 26: 17, 27: 17}

P2P_UP, P2P_INIT, P2P_DOWN = 0, 1, 2


def tlv(t, v):
    return struct.pack("!BB", t, len(v)) + v


def tlvs(data):
    """the TLVs of the bytes, as a list of (type, value)"""
    out = []
    while len(data) >= 2:
        t, n = data[0], data[1]
        out.append((t, data[2 : 2 + n]))
        data = data[2 + n :]
    return out


def ip4_reach(prefix, metric, down=False):
    n = ipaddress.ip_network(prefix)
    nb = (n.prefixlen + 7) // 8
    flags = n.prefixlen | (0x80 if down else 0)
    return struct.pack("!IB", metric, flags) + n.network_address.packed[:nb]


def ip6_reach(prefix, metric):
    n = ipaddress.ip_network(prefix)
    nb = (n.prefixlen + 7) // 8
    return struct.pack("!IBB", metric, 0, n.prefixlen) + n.network_address.packed[:nb]


def is_reach(node_id, metric):
    return node_id + struct.pack("!I", metric)[1:] + b"\x00"


def isis_hdr(pdu_type):
    return struct.pack("!BBBBBBBB", 0x83, HDR_LEN[pdu_type], 1, 0, pdu_type, 1, 0, 0)


def with_len(pdu, offset):
    return pdu[:offset] + struct.pack("!H", len(pdu)) + pdu[offset + 2 :]


def hmac_sign(pdu, key, alg="sha256", is_lsp=False):
    """fills the zeroed digest of the authentication TLV of RFC 5310, of an
    LSP without its lifetime and checksum"""
    digest_len = hashlib.new(alg).digest_size
    i = pdu.index(b"\x0a" + bytes([3 + digest_len]) + b"\x03")
    data = bytearray(pdu)
    data[i + 5 : i + 5 + digest_len] = bytes(digest_len)
    if is_lsp:
        data[10:12] = b"\x00\x00"
        data[24:26] = b"\x00\x00"
    d = hmac.new(key, bytes(data), alg).digest()
    return pdu[: i + 5] + d + pdu[i + 5 + digest_len :]


def auth_tlv(key_id, alg="sha256"):
    digest_len = hashlib.new(alg).digest_size
    return tlv(10, struct.pack("!BH", 3, key_id) + b"\x00" * digest_len)


class Pdu:
    """an IS-IS PDU VPP sent"""

    def __init__(self, p):
        raw = bytes(p[LLC].payload)
        self.type = raw[4] & 0x1F
        hl = raw[1]
        if self.type in (L1_LAN_IIH, L2_LAN_IIH, P2P_IIH):
            n = struct.unpack("!H", raw[8 + 9 : 8 + 11])[0]
        else:
            n = struct.unpack("!H", raw[8:10])[0]
        self.raw = raw[:n]
        self.hdr = self.raw[:hl]
        self.tlvs = tlvs(self.raw[hl:])
        self.src_mac = p[Dot3].src
        self.dst_mac = p[Dot3].dst

    def tlv(self, t):
        return [v for (x, v) in self.tlvs if x == t]

    @property
    def lsp_id(self):
        return self.raw[12:20]

    @property
    def seq(self):
        return struct.unpack("!I", self.raw[20:24])[0]

    @property
    def lifetime(self):
        return struct.unpack("!H", self.raw[10:12])[0]

    def snp_entries(self):
        out = []
        for v in self.tlv(9):
            for i in range(0, len(v), 16):
                lifetime, lsp_id, seq = struct.unpack("!H8sI", v[i : i + 14])
                out.append((lsp_id, seq, lifetime))
        return out


@unittest.skipIf("isis" in config.excluded_plugins, "Exclude IS-IS plugin tests")
class TestISIS(VppTestCase):
    """IS-IS Test Case"""

    @classmethod
    def setUpClass(cls):
        super(TestISIS, cls).setUpClass()
        cls.create_pg_interfaces(range(2))
        for i in cls.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.config_ip6()

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super(TestISIS, cls).tearDownClass()

    def setUp(self):
        super(TestISIS, self).setUp()
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.vapi.cli(f"set isis net {VPP_NET}")
        self.vapi.cli("set isis hostname vpp")
        self.seq = 1

    def tearDown(self):
        self.vapi.cli("delete isis")
        super(TestISIS, self).tearDown()

    def show(self, what):
        return json.loads(self.vapi.cli(f"show isis {what} | json"))

    def wait_for(self, fn, timeout=10, remark="", keepalive=None):
        """moves the clock of VPP until fn returns true, keepalive is an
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

    def send(self, itf, pkts):
        itf.add_stream(pkts if isinstance(pkts, list) else [pkts])
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

    def frame(self, itf, pdu, dst):
        return (
            Dot3(src=itf.remote_mac, dst=dst)
            / LLC(dsap=0xFE, ssap=0xFE, ctrl=3)
            / Raw(pdu)
        )

    def expect(self, itf, types, timeout=3, match=None):
        """the next PDU of one of the types VPP sent, others are skipped,
        moves the clock of VPP by up to timeout seconds meanwhile"""

        def skip(p):
            if not p.haslayer(LLC) or p[LLC].dsap != 0xFE:
                return True
            if Pdu(p).type not in types:
                return True
            return match is not None and not match(Pdu(p))

        step = 0.2
        for _ in range(round(timeout / step)):
            try:
                return Pdu(itf.wait_for_packet(0.01, filter_out_fn=skip))
            except CaptureTimeoutError:
                self.virtual_sleep(step)
        return Pdu(itf.wait_for_packet(0.01, filter_out_fn=skip))

    def adj(self, sysid=NBR_SYSID):
        name = ".".join(sysid.hex()[i : i + 4] for i in range(0, 12, 4))
        for a in self.show("adjacency"):
            if a["system_id"] == name:
                return a
        return None

    def adj_state(self, sysid=NBR_SYSID):
        a = self.adj(sysid)
        return a["state"] if a else None

    def iih_tlvs(self, itf, circuit_type=3, extra=b""):
        return (
            tlv(1, bytes([len(AREA)]) + AREA)
            + tlv(129, b"\xcc\x8e")
            + tlv(132, ipaddress.ip_address(itf.remote_ip4).packed)
            + tlv(232, ipaddress.ip_address(itf.remote_ip6_ll).packed)
            + extra
        )

    def p2p_iih(self, itf, state, nbr=None, circuit_type=3, extra=b"", key=None):
        adj = struct.pack("!BI", state, 7)
        if nbr:
            adj += nbr + struct.pack("!I", itf.sw_if_index)
        t = self.iih_tlvs(itf, extra=extra) + tlv(240, adj)
        if key:
            t = auth_tlv(1) + t
        pdu = (
            isis_hdr(P2P_IIH)
            + struct.pack("!B6sHHB", circuit_type, NBR_SYSID, 30, 0, 1)
            + t
        )
        pdu = with_len(pdu, 17)
        if key:
            pdu = hmac_sign(pdu, key)
        return self.frame(itf, pdu, ALL_ISS)

    def lan_iih(self, itf, level, neighbors=(), prio=64, lan_id=None, sysid=NBR_SYSID):
        lan_id = lan_id or sysid + b"\x01"
        t = self.iih_tlvs(itf)
        if neighbors:
            t += tlv(6, b"".join(neighbors))
        pdu_type = L1_LAN_IIH if level == 1 else L2_LAN_IIH
        pdu = (
            isis_hdr(pdu_type)
            + struct.pack("!B6sHHB7s", level, sysid, 30, 0, prio, lan_id)
            + t
        )
        pdu = with_len(pdu, 17)
        return self.frame(itf, pdu, ALL_L1_ISS if level == 1 else ALL_L2_ISS)

    def p2p_up(self, itf, extra=b"", circuit_type=3):
        """brings the three-way p2p adjacency with VPP up"""
        self.vapi.cli(f"set isis interface {itf.name} network point-to-point")
        self.send(
            itf, self.p2p_iih(itf, P2P_DOWN, extra=extra, circuit_type=circuit_type)
        )
        iih = self.expect(
            itf, [P2P_IIH], match=lambda p: p.tlv(240) and p.tlv(240)[0][0] == P2P_INIT
        )
        self.assertEqual(iih.tlv(240)[0][5:11], NBR_SYSID)
        self.send(
            itf,
            self.p2p_iih(
                itf, P2P_UP, VPP_SYSID, extra=extra, circuit_type=circuit_type
            ),
        )
        self.wait_for(lambda: self.adj_state() == "up", remark="adjacency up")

    def lsp(
        self,
        level,
        tlv_bytes,
        seq=None,
        lifetime=1200,
        lsp_id=None,
        att=False,
        key=None,
    ):
        lsp_id = lsp_id or NBR_SYSID + b"\x00\x00"
        if seq is None:
            seq = self.seq
            self.seq += 1
        flags = 0x3 | (0x08 if att else 0)
        pdu_type = L1_LSP if level == 1 else L2_LSP
        if key:
            tlv_bytes = auth_tlv(1) + tlv_bytes
        pdu = (
            isis_hdr(pdu_type)
            + struct.pack("!HH8sIHB", 0, lifetime, lsp_id, seq, 0, flags)
            + tlv_bytes
        )
        pdu = with_len(pdu, 8)
        if key:
            pdu = hmac_sign(pdu, key, is_lsp=True)
        if lifetime:
            pdu = pdu[:24] + fletcher16_checkbytes(pdu[12:], 12) + pdu[26:]
        return pdu

    def nbr_lsp_tlvs(self, prefixes=(), prefixes6=(), mt=False, hostname=b"nbr"):
        t = tlv(1, bytes([len(AREA)]) + AREA) + tlv(129, b"\xcc\x8e")
        t += tlv(137, hostname)
        if mt:
            t += tlv(229, struct.pack("!HH", 0, 2))
        t += tlv(22, is_reach(VPP_SYSID + b"\x00", 10))
        if mt:
            t += tlv(222, struct.pack("!H", 2) + is_reach(VPP_SYSID + b"\x00", 10))
        if prefixes:
            t += tlv(135, b"".join(ip4_reach(p, m) for (p, m) in prefixes))
        if prefixes6:
            body = b"".join(ip6_reach(p, m) for (p, m) in prefixes6)
            t += tlv(237, struct.pack("!H", 2) + body) if mt else tlv(236, body)
        return t

    def route(self, prefix):
        for r in self.show("route"):
            if r["prefix"] == prefix:
                return r
        return None

    def vpp_lsp(self, itf, level, match=None, timeout=5):
        types = [L1_LSP if level == 1 else L2_LSP]
        return self.expect(
            itf,
            types,
            timeout=timeout,
            match=lambda p: p.lsp_id == VPP_SYSID + b"\x00\x00"
            and (match is None or match(p)),
        )

    def test_p2p_adjacency(self):
        """three-way handshake of a point-to-point adjacency"""
        self.vapi.cli(f"set isis interface {self.pg0.name} network point-to-point")
        iih = self.expect(self.pg0, [P2P_IIH])
        self.assertEqual(iih.dst_mac, ALL_ISS)
        self.assertEqual(iih.tlv(240)[0][0], P2P_DOWN)
        self.assertEqual(iih.tlv(1)[0], bytes([len(AREA)]) + AREA)
        self.assertEqual(
            iih.tlv(132)[0], ipaddress.ip_address(self.pg0.local_ip4).packed
        )

        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_DOWN))
        self.wait_for(lambda: self.adj_state() == "initializing", remark="init")
        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_UP, VPP_SYSID))
        self.wait_for(lambda: self.adj_state() == "up", remark="up")
        iih = self.expect(
            self.pg0, [P2P_IIH], timeout=12, match=lambda p: p.tlv(240)[0][0] == P2P_UP
        )
        self.assertEqual(iih.tlv(240)[0][5:11], NBR_SYSID)

        # the neighbor goes silent, the holding time is 30 seconds
        self.virtual_sleep(31)
        self.assertIsNone(self.adj())

    def test_lan_adjacency_dis(self):
        """adjacency on a LAN and the election of the DIS"""
        self.vapi.cli("set isis router is-type level-1")
        self.vapi.cli(f"set isis interface {self.pg0.name}")
        iih = self.expect(self.pg0, [L1_LAN_IIH])
        self.assertEqual(iih.dst_mac, ALL_L1_ISS)

        self.send(self.pg0, self.lan_iih(self.pg0, 1, prio=100))
        self.wait_for(lambda: self.adj_state() == "initializing", remark="init")
        our_mac = bytes.fromhex(self.pg0.remote_mac.replace(":", ""))
        vpp_mac = bytes.fromhex(self.pg0.local_mac.replace(":", ""))
        iih = self.expect(
            self.pg0,
            [L1_LAN_IIH],
            timeout=12,
            match=lambda p: p.tlv(6) and our_mac in p.tlv(6)[0],
        )

        # the neighbor has the higher priority and is the DIS
        self.send(self.pg0, self.lan_iih(self.pg0, 1, [vpp_mac], prio=100))
        self.wait_for(lambda: self.adj_state() == "up", remark="up")
        self.wait_for(
            lambda: self.show(f"interface {self.pg0.name}")[0]["dis_l1"]
            == "0000.0000.0002.01",
            remark="neighbor DIS",
        )

        # with a lower priority, VPP is the DIS and has the pseudonode
        self.send(self.pg0, self.lan_iih(self.pg0, 1, [vpp_mac], prio=10))
        self.wait_for(
            lambda: "(self)" in self.show(f"interface {self.pg0.name}")[0]["dis_l1"],
            remark="VPP DIS",
        )
        pn = VPP_SYSID + bytes(
            [self.show(f"interface {self.pg0.name}")[0]["circuit_id"]]
        )
        self.wait_for(
            lambda: any(
                l["lsp_id"].startswith("0000.0000.0001.%02x" % pn[6])
                for l in self.show("database")
            ),
            remark="pseudonode LSP",
        )
        # the CSNPs of the DIS describe the pseudonode once it is there
        csnp = self.expect(
            self.pg0,
            [L1_CSNP],
            timeout=12,
            match=lambda p: pn + b"\x00" in [e[0] for e in p.snp_entries()],
        )
        self.assertEqual(csnp.dst_mac, ALL_L1_ISS)
        self.assertIn(VPP_SYSID + b"\x00\x00", [e[0] for e in csnp.snp_entries()])

    def test_routes(self):
        """the routes of the LSP of a neighbor, and the LSP of VPP"""
        self.vapi.cli("set isis router is-type level-2-only")
        self.p2p_up(self.pg0)

        # VPP describes the database when the adjacency comes up
        self.expect(self.pg0, [L2_CSNP])
        own = self.vpp_lsp(self.pg0, 2, match=lambda p: p.tlv(22))
        self.assertIn(is_reach(NBR_SYSID + b"\x00", 10), own.tlv(22)[0])
        self.assertEqual(own.tlv(137)[0], b"vpp")
        net = ipaddress.ip_network(self.pg0.local_ip4 + "/24", strict=False)
        self.assertIn(ip4_reach(str(net), 10), own.tlv(135)[0])

        lsp = self.lsp(
            2,
            self.nbr_lsp_tlvs(
                prefixes=[("10.99.0.0/24", 5)], prefixes6=[("2001:db8:99::/64", 5)]
            ),
        )
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))

        # the LSP is acknowledged
        psnp = self.expect(self.pg0, [L2_PSNP], timeout=5)
        self.assertEqual(psnp.snp_entries()[0][:2], (NBR_SYSID + b"\x00\x00", 1))

        r = self.wait_for(lambda: self.route("10.99.0.0/24"), remark="route")
        self.assertEqual(r["metric"], 15)
        self.assertIn(self.pg0.remote_ip4, r["nexthops"])
        r6 = self.wait_for(lambda: self.route("2001:db8:99::/64"), remark="route6")
        ll = str(ipaddress.ip_address(self.pg0.remote_ip6_ll))
        self.assertIn(ll, r6["nexthops"])
        fib = self.vapi.cli("show ip fib 10.99.0.0/24")
        self.assertIn(self.pg0.remote_ip4, fib)
        fib6 = self.vapi.cli("show ip6 fib 2001:db8:99::/64")
        self.assertIn(ll, fib6)
        self.assertIn("nbr", [a["hostname"] for a in self.show("adjacency")])

        # the neighbor purges its LSP
        purge = self.lsp(2, b"", lifetime=0)
        self.send(self.pg0, self.frame(self.pg0, purge, ALL_ISS))
        self.wait_for(lambda: self.route("10.99.0.0/24") is None, remark="purge")
        self.assertNotIn(self.pg0.remote_ip4, self.vapi.cli("show ip fib 10.99.0.0/24"))

    def test_multi_topology(self):
        """IPv6 routes of its own topology, RFC 5120"""
        self.vapi.cli("set isis router is-type level-2-only multi-topology on")
        mt = tlv(229, struct.pack("!HH", 0, 2))
        self.p2p_up(self.pg0, extra=mt)
        own = self.vpp_lsp(self.pg0, 2, match=lambda p: p.tlv(222))
        self.assertEqual(own.tlv(229)[0], struct.pack("!HH", 0, 2))
        self.assertEqual(own.tlv(222)[0][:2], struct.pack("!H", 2))
        self.assertTrue(own.tlv(237))
        self.assertFalse(own.tlv(236))

        lsp = self.lsp(
            2, self.nbr_lsp_tlvs(prefixes6=[("2001:db8:77::/64", 3)], mt=True)
        )
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))
        r = self.wait_for(lambda: self.route("2001:db8:77::/64"), remark="mt route")
        self.assertEqual(r["metric"], 13)

    def test_level1_default(self):
        """a level 1 router has a default route to the attached router"""
        self.vapi.cli("set isis router is-type level-1")
        self.p2p_up(self.pg0, circuit_type=1)
        lsp = self.lsp(1, self.nbr_lsp_tlvs(), att=True)
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))
        r = self.wait_for(lambda: self.route("0.0.0.0/0"), remark="default route")
        self.assertIn(self.pg0.remote_ip4, r["nexthops"])
        self.assertEqual(r["level"], 1)

    def test_own_lsp(self):
        """an own LSP from before a restart is overtaken"""
        self.vapi.cli("set isis router is-type level-2-only")
        self.p2p_up(self.pg0)
        own = self.vpp_lsp(self.pg0, 2)
        old = self.lsp(2, b"", seq=own.seq + 10, lsp_id=VPP_SYSID + b"\x00\x00")
        self.send(self.pg0, self.frame(self.pg0, old, ALL_ISS))
        new = self.vpp_lsp(self.pg0, 2, match=lambda p: p.seq == own.seq + 11)
        self.assertTrue(new.tlv(22))

        # a purge of it too
        purge = self.lsp(
            2, b"", seq=new.seq + 1, lifetime=0, lsp_id=VPP_SYSID + b"\x00\x00"
        )
        self.send(self.pg0, self.frame(self.pg0, purge, ALL_ISS))
        new = self.vpp_lsp(self.pg0, 2, match=lambda p: p.seq == own.seq + 13)
        self.assertGreater(new.lifetime, 0)

    def test_auth_hmac(self):
        """hellos and LSPs with HMAC-SHA-256 of RFC 5310"""
        key = b"secret"
        self.vapi.cli("set isis router is-type level-2-only")
        self.vapi.cli(f"set isis interface {self.pg0.name} network point-to-point")
        self.vapi.cli(
            f"set isis authentication interface {self.pg0.name} key-id 1 key secret"
        )
        self.vapi.cli("set isis authentication level 2 key-id 1 key secret")
        iih = self.expect(self.pg0, [P2P_IIH])
        a = iih.tlv(10)[0]
        self.assertEqual(a[:3], b"\x03\x00\x01")
        self.assertEqual(hmac_sign(iih.raw, key), iih.raw)

        # without the authentication VPP ignores the neighbor
        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_DOWN))
        self.virtual_sleep(1)
        self.assertIsNone(self.adj())

        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_DOWN, key=key))
        self.wait_for(lambda: self.adj_state() == "initializing", remark="init")
        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_UP, VPP_SYSID, key=key))
        self.wait_for(lambda: self.adj_state() == "up", remark="up")

        own = self.vpp_lsp(self.pg0, 2)
        self.assertEqual(hmac_sign(own.raw, key, is_lsp=True), own.raw)

        lsp = self.lsp(
            2, self.nbr_lsp_tlvs(prefixes=[("10.98.0.0/24", 1)]), key=b"wrong"
        )
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))
        self.virtual_sleep(1)
        self.assertIsNone(self.route("10.98.0.0/24"))
        lsp = self.lsp(2, self.nbr_lsp_tlvs(prefixes=[("10.98.0.0/24", 1)]), key=key)
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))
        self.wait_for(lambda: self.route("10.98.0.0/24"), remark="route")

    def test_auth_level_change(self):
        """the own LSPs go out again when the authentication of the level
        changes"""
        self.vapi.cli("set isis router is-type level-2-only")
        self.p2p_up(self.pg0)
        own = self.vpp_lsp(self.pg0, 2)
        self.assertFalse(own.tlv(10))
        self.vapi.cli("set isis authentication level 2 password secret")
        new = self.vpp_lsp(self.pg0, 2, match=lambda p: p.seq > own.seq)
        self.assertEqual(new.tlv(10)[0], b"\x01secret")
        self.assertEqual(new.tlv(22), own.tlv(22))

    def test_interface_delete(self):
        """an interface IS-IS runs on is deleted"""
        self.vapi.cli("create loopback interface")
        lo = [
            i for i in self.vapi.cli("show interface").split() if i.startswith("loop")
        ][-1]
        self.vapi.cli(f"set interface state {lo} up")
        self.vapi.cli(f"set interface ip address {lo} 10.66.0.1/24")
        self.vapi.cli(f"set isis interface {lo}")
        self.wait_for(
            lambda: self.show(f"interface {lo}")[0]["state"] == "up", remark="up"
        )
        self.vapi.cli(f"delete loopback interface intfc {lo}")
        self.assertEqual(self.show("interface"), [])
        self.assertEqual(self.show("")[0]["interfaces"], 0)

    def test_gr_helper(self):
        """the adjacency of a restarting neighbor stays up, RFC 8706"""
        self.vapi.cli("set isis router is-type level-2-only")
        self.p2p_up(self.pg0)
        lsp = self.lsp(2, self.nbr_lsp_tlvs(prefixes=[("10.97.0.0/24", 1)]))
        self.send(self.pg0, self.frame(self.pg0, lsp, ALL_ISS))
        self.wait_for(lambda: self.route("10.97.0.0/24"), remark="route")

        # the neighbor restarts, it lost the three-way state
        rr = tlv(211, b"\x01\x00\x1e")
        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_DOWN, extra=rr))
        self.wait_for(lambda: self.adj()["restart"] == "helping", remark="helping")
        self.assertEqual(self.adj_state(), "up")
        # the database at once, then the acknowledgement
        self.expect(self.pg0, [L2_CSNP])
        iih = self.expect(self.pg0, [P2P_IIH], match=lambda p: p.tlv(211))
        self.assertEqual(iih.tlv(211)[0][0] & 0x2, 0x2)
        self.assertEqual(iih.tlv(211)[0][3:9], NBR_SYSID)
        self.assertIsNotNone(self.route("10.97.0.0/24"))

        # it is back
        self.send(self.pg0, self.p2p_iih(self.pg0, P2P_UP, VPP_SYSID))
        self.wait_for(lambda: self.adj()["restart"] == "-", remark="help ended")
        self.assertEqual(self.adj_state(), "up")

    def test_redistribute(self):
        """static routes described in the LSPs"""
        self.vapi.cli("set isis router is-type level-2-only")
        self.vapi.cli(f"ip route add 192.0.2.0/24 via {self.pg1.remote_ip4}")
        self.vapi.cli("set isis redistribute static metric 20")
        self.p2p_up(self.pg0)
        self.vpp_lsp(
            self.pg0,
            2,
            timeout=10,
            match=lambda p: p.tlv(135)
            and ip4_reach("192.0.2.0/24", 20) in p.tlv(135)[0],
        )
        self.vapi.cli(f"ip route del 192.0.2.0/24 via {self.pg1.remote_ip4}")


@unittest.skipIf("isis" in config.excluded_plugins, "Exclude IS-IS plugin tests")
class TestISISYamlConfig(VppYamlTestCase):
    """the isis key of the router section of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
interfaces:
  lo0: { type: loopback, state: up, ip4: { address: 10.1.0.1/24 } }
  lo1:
    type: loopback
    state: up
    vrf: blue
    ip4: { address: 10.5.0.1/24 }
router:
  vrfs:
    blue:
      table-id: 5
  isis:
    instances:
      default:
        net: [49.0001.0000.0000.0001.00, 49.0002.0000.0000.0001.00]
        is-type: level-2-only
        hostname: vpp
        multi-topology: true
        level-2-authentication:
          keys:
            1: { key: one }
            2: { algorithm: hmac-sha-512, key: two }
        interfaces:
          lo0:
            network: point-to-point
            metric: 20
            hello-interval: 5
            authentication: { password: secret }
        redistribute:
          static: { metric: 30, level: level-2 }
      blue:
        net: [49.0005.0000.0000.0005.00]
        graceful-restart: { planned-only: true }
        interfaces:
          lo1: { passive: true }
"""

    def show(self, what):
        return json.loads(self.vapi.cli(f"show isis {what} | json"))

    def test_yaml_config(self):
        """instances and interfaces"""
        inst = {i["vrf"]: i for i in self.show("")}
        self.assertEqual(inst[0]["system_id"], "0000.0000.0001")
        self.assertEqual(inst[0]["areas"], "49.0001 49.0002")
        self.assertEqual(inst[0]["is_type"], "level-2-only")
        self.assertEqual(inst[0]["hostname"], "vpp")
        self.assertIn("mt", inst[0]["flags"])
        self.assertEqual(inst[5]["system_id"], "0000.0000.0005")
        self.assertEqual(inst[5]["gr_helper"], "planned-only")

        intf = {i["interface"]: i for i in self.show("interface")}
        self.assertEqual(intf["lo0"]["network"], "point-to-point")
        self.assertEqual(intf["lo0"]["metric"], 20)
        self.assertEqual(intf["lo0"]["hello"], 5)
        self.assertEqual(intf["lo0"]["auth"], "cleartext")
        self.assertEqual(intf["lo1"]["vrf"], 5)
        self.assertEqual(intf["lo1"]["state"], "passive")

        # the LSPs come after the delay of a configuration change
        for i in range(50):
            db = self.vapi.cli("show isis database detail")
            if "10.5.0.0/24" in db:
                break
            self.virtual_sleep(0.2)
        self.assertIn("10.1.0.0/24 metric 20", db)
        self.assertIn("10.5.0.0/24 metric 10", db)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
