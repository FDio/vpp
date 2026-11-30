#!/usr/bin/env python3
"""Policy 1:1 NAT functional tests"""

import unittest
from scapy.layers.inet import Ether, IP, TCP, UDP, ICMP, fragment
from scapy.packet import Raw
from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_ip_route import VppIpRoute, VppRoutePath
from vpp_papi import VppEnum
from config import config


@unittest.skipIf("nat" in config.excluded_plugins, "Exclude NAT plugin tests")
class TestPNAT(VppTestCase):
    """PNAT Test Case"""

    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super(TestPNAT, cls).setUpClass()
        cls.create_pg_interfaces(range(2))
        cls.interfaces = list(cls.pg_interfaces)

    @classmethod
    def tearDownClass(cls):
        super(TestPNAT, cls).tearDownClass()

    def setUp(self):
        super(TestPNAT, self).setUp()
        for i in self.interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()

    def tearDown(self):
        super(TestPNAT, self).tearDown()
        if not self.vpp_dead:
            for i in self.pg_interfaces:
                i.unconfig_ip4()
                i.admin_down()

    def validate(self, rx, expected):
        self.assertEqual(bytes(rx), bytes(expected))

    def validate_bytes(self, rx, expected):
        self.assertEqual(rx, expected)

    def ping_check(self):
        """Verify non matching traffic works."""
        p_ether = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)

        icmpecho = IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4) / ICMP()
        reply = IP(src=self.pg0.local_ip4, dst=self.pg0.remote_ip4) / ICMP(
            type="echo-reply"
        )
        rx = self.send_and_expect(self.pg0, p_ether / icmpecho * 1, self.pg0)
        for p in rx:
            reply[IP].id = p[IP].id
            self.validate(p[1], reply)

    def test_pnat(self):
        """PNAT test"""

        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        tests = [
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {
                    "mask": 0xA,
                    "dst": "10.10.10.10",
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0x2, "dst": self.pg1.remote_ip4},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst="10.10.10.10") / UDP(dport=6871)
                ),
                "reply": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=6871)
                ),
            },
            {
                "input": PNAT_IP4_OUTPUT,
                "sw_if_index": self.pg1.sw_if_index,
                "match": {
                    "mask": 0x9,
                    "src": self.pg0.remote_ip4,
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0x1, "src": "11.11.11.11"},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=6871)
                ),
                "reply": (
                    IP(src="11.11.11.11", dst=self.pg1.remote_ip4) / UDP(dport=6871)
                ),
            },
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {
                    "mask": 0xA,
                    "dst": "10.10.10.10",
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0xA, "dst": self.pg1.remote_ip4, "dport": 5555},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst="10.10.10.10")
                    / UDP(sport=65530, dport=6871)
                ),
                "reply": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(sport=65530, dport=5555)
                ),
            },
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {
                    "mask": 0xA,
                    "dst": self.pg1.remote_ip4,
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0x8, "dport": 5555},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=6871, chksum=0)
                ),
                "reply": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=5555, chksum=0)
                ),
            },
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {"mask": 0x2, "dst": self.pg1.remote_ip4, "proto": 1},
                "rewrite": {"mask": 0x1, "src": "8.8.8.8"},
                "send": (IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4) / ICMP()),
                "reply": IP(src="8.8.8.8", dst=self.pg1.remote_ip4) / ICMP(),
            },
        ]

        p_ether = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
        for t in tests:
            rv = self.vapi.pnat_binding_add(match=t["match"], rewrite=t["rewrite"])
            self.vapi.pnat_binding_attach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )

            reply = t["reply"]
            reply[IP].ttl -= 1
            rx = self.send_and_expect(self.pg0, p_ether / t["send"] * 1, self.pg1)
            for p in rx:
                # p.show2()
                self.validate(p[1], reply)

            self.ping_check()

            self.vapi.pnat_binding_detach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv.binding_index)

    def test_pnat_show(self):
        """PNAT show tests"""

        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        tests = [
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {
                    "mask": 0xA,
                    "dst": "10.10.10.10",
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0x2, "dst": self.pg1.remote_ip4},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst="10.10.10.10") / UDP(dport=6871)
                ),
                "reply": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=6871)
                ),
            },
            {
                "input": PNAT_IP4_OUTPUT,
                "sw_if_index": self.pg1.sw_if_index,
                "match": {
                    "mask": 0x9,
                    "src": self.pg0.remote_ip4,
                    "proto": 17,
                    "dport": 6871,
                },
                "rewrite": {"mask": 0x1, "src": "11.11.11.11"},
                "send": (
                    IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
                    / UDP(dport=6871)
                ),
                "reply": (
                    IP(src="11.11.11.11", dst=self.pg1.remote_ip4) / UDP(dport=6871)
                ),
            },
        ]
        binding_index = []
        for t in tests:
            rv = self.vapi.pnat_binding_add(match=t["match"], rewrite=t["rewrite"])
            binding_index.append(rv.binding_index)
            self.vapi.pnat_binding_attach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )

        l = list(self.vapi.vpp.details_iter(self.vapi.pnat_bindings_get))
        self.assertEqual(len(l), len(tests))

        l = list(self.vapi.vpp.details_iter(self.vapi.pnat_interfaces_get))
        self.assertEqual(len(l), 2)

        self.logger.info(self.vapi.cli("show pnat translations"))
        self.logger.info(self.vapi.cli("show pnat interfaces"))

        for i, t in enumerate(tests):
            self.vapi.pnat_binding_detach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=binding_index[i],
            )
            self.vapi.pnat_binding_del(binding_index=binding_index[i])

    def test_pnat_wildcard_proto(self):
        """
        PNAT test wildcard IP protocol, PNAT_PROTO for mask should be set by
        handler
        """

        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        tests = [
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {"mask": 0x2, "dst": "10.10.10.10"},
                "rewrite": {"mask": 0x2, "dst": self.pg1.remote_ip4},
                "send": (IP(src=self.pg0.remote_ip4, dst="10.10.10.10")),
                "reply": (IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)),
            },
            {
                "input": PNAT_IP4_OUTPUT,
                "sw_if_index": self.pg1.sw_if_index,
                "match": {"mask": 0x1, "src": self.pg0.remote_ip4},
                "rewrite": {"mask": 0x1, "src": "11.11.11.11"},
                "send": (IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)),
                "reply": (IP(src="11.11.11.11", dst=self.pg1.remote_ip4)),
            },
        ]

        p_ether = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
        for t in tests:
            rv = self.vapi.pnat_binding_add(match=t["match"], rewrite=t["rewrite"])
            self.vapi.pnat_binding_attach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )

            reply = t["reply"]
            reply[IP].ttl -= 1
            rx = self.send_and_expect(self.pg0, p_ether / t["send"] * 1, self.pg1)
            for p in rx:
                self.validate(p[1], reply)

            self.ping_check()

            self.vapi.pnat_binding_detach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv.binding_index)

    def test_pnat_wildcard_proto_v2(self):
        """PNAT test wildcard IP protocol using pnat_binding_add_v2"""

        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        tests = [
            {
                "input": PNAT_IP4_INPUT,
                "sw_if_index": self.pg0.sw_if_index,
                "match": {"mask": 0x42, "dst": "10.10.10.10"},
                "rewrite": {"mask": 0x42, "dst": self.pg1.remote_ip4},
                "send": (IP(src=self.pg0.remote_ip4, dst="10.10.10.10")),
                "reply": (IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)),
            },
            {
                "input": PNAT_IP4_OUTPUT,
                "sw_if_index": self.pg1.sw_if_index,
                "match": {"mask": 0x41, "src": self.pg0.remote_ip4},
                "rewrite": {"mask": 0x41, "src": "11.11.11.11"},
                "send": (IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)),
                "reply": (IP(src="11.11.11.11", dst=self.pg1.remote_ip4)),
            },
        ]

        p_ether = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
        for t in tests:
            rv = self.vapi.pnat_binding_add_v2(match=t["match"], rewrite=t["rewrite"])
            self.vapi.pnat_binding_attach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )

            reply = t["reply"]
            reply[IP].ttl -= 1
            rx = self.send_and_expect(self.pg0, p_ether / t["send"] * 1, self.pg1)
            for p in rx:
                self.validate(p[1], reply)

            self.ping_check()

            self.vapi.pnat_binding_detach(
                sw_if_index=t["sw_if_index"],
                attachment=t["input"],
                binding_index=rv.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv.binding_index)

    def test_pnat_fragmented_udp(self):
        """PNAT fragmented IPv4 UDP L4 checksum update via SVR"""
        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        payload = b"F" * 2000
        rv_in = self.vapi.pnat_binding_add_v2(
            match={"mask": 0x2, "dst": "10.10.10.10"},
            rewrite={"mask": 0x2, "dst": self.pg1.remote_ip4},
        )
        self.vapi.pnat_binding_attach(
            sw_if_index=self.pg0.sw_if_index,
            attachment=PNAT_IP4_INPUT,
            binding_index=rv_in.binding_index,
        )

        rv_out = self.vapi.pnat_binding_add_v2(
            match={"mask": 0x1, "src": self.pg0.remote_ip4},
            rewrite={"mask": 0x1, "src": "11.11.11.11"},
        )
        self.vapi.pnat_binding_attach(
            sw_if_index=self.pg1.sw_if_index,
            attachment=PNAT_IP4_OUTPUT,
            binding_index=rv_out.binding_index,
        )

        try:
            pkt = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.10", id=0x3344)
                / UDP(sport=40000, dport=6871)
                / Raw(payload)
            )
            frags = fragment(pkt, fragsize=1000)
            tx = [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac) / f
                for f in frags
            ]
            rx = self.send_and_expect(self.pg0, tx, self.pg1)
            self.assertEqual(len(rx), len(frags))

            rx_sorted = sorted(rx, key=lambda p: p[IP].frag)
            reassembled_payload = b"".join(bytes(p[IP].payload) for p in rx_sorted)
            expected_full = (
                IP(src="11.11.11.11", dst=self.pg1.remote_ip4)
                / UDP(sport=40000, dport=6871)
                / Raw(payload)
            )
            expected_built = IP(bytes(expected_full))
            self.assertEqual(bytes(expected_built[UDP]), reassembled_payload)
        finally:
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg0.sw_if_index,
                attachment=PNAT_IP4_INPUT,
                binding_index=rv_in.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv_in.binding_index)
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg1.sw_if_index,
                attachment=PNAT_IP4_OUTPUT,
                binding_index=rv_out.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv_out.binding_index)

    def test_pnat_icmp_errors(self):
        """PNAT embedded header translation for ICMPv4 error messages"""
        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT
        p_ether = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)

        # 1. Wildcard 1:1 Floating IP inbound PMTUD (ICMP Type 3 Code 4) & Port Unreachable
        rv_in = self.vapi.pnat_binding_add_v2(
            match={"mask": 0x2, "dst": "10.10.10.10"},
            rewrite={"mask": 0x2, "dst": self.pg1.remote_ip4},
        )
        self.vapi.pnat_binding_attach(
            sw_if_index=self.pg0.sw_if_index,
            attachment=PNAT_IP4_INPUT,
            binding_index=rv_in.binding_index,
        )
        try:
            orig_tcp = (
                IP(src="10.10.10.10", dst=self.pg0.remote_ip4, flags="DF")
                / TCP(sport=443, dport=54321, seq=1000)
                / Raw(b"T" * 24)
            )
            send_ptb = (
                IP(src="198.18.199.2", dst="10.10.10.10", ttl=64)
                / ICMP(type=3, code=4, nexthopmtu=1350)
                / IP(bytes(orig_tcp))
            )
            exp_inner = (
                IP(src=self.pg1.remote_ip4, dst=self.pg0.remote_ip4, flags="DF")
                / TCP(sport=443, dport=54321, seq=1000)
                / Raw(b"T" * 24)
            )
            exp_ptb = (
                IP(src="198.18.199.2", dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=3, code=4, nexthopmtu=1350)
                / IP(bytes(exp_inner))
            )
            rx = self.send_and_expect(self.pg0, [p_ether / send_ptb], self.pg1)
            self.validate(rx[0][IP], exp_ptb)

            orig_udp = (
                IP(src="10.10.10.10", dst=self.pg0.remote_ip4)
                / UDP(sport=51820, dport=39999)
                / Raw(b"U" * 16)
            )
            send_unreach = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.10", ttl=64)
                / ICMP(type=3, code=3)
                / IP(bytes(orig_udp))
            )
            exp_udp_inner = (
                IP(src=self.pg1.remote_ip4, dst=self.pg0.remote_ip4)
                / UDP(sport=51820, dport=39999)
                / Raw(b"U" * 16)
            )
            exp_unreach = (
                IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=3, code=3)
                / IP(bytes(exp_udp_inner))
            )
            rx = self.send_and_expect(self.pg0, [p_ether / send_unreach], self.pg1)
            self.validate(rx[0][IP], exp_unreach)
        finally:
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg0.sw_if_index,
                attachment=PNAT_IP4_INPUT,
                binding_index=rv_in.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv_in.binding_index)

        # 2. Outbound 1:1 SNAT ICMP error (inner dst translated to public IP)
        rv_out = self.vapi.pnat_binding_add_v2(
            match={"mask": 0x1, "src": self.pg0.remote_ip4},
            rewrite={"mask": 0x1, "src": "11.11.11.11"},
        )
        self.vapi.pnat_binding_attach(
            sw_if_index=self.pg1.sw_if_index,
            attachment=PNAT_IP4_OUTPUT,
            binding_index=rv_out.binding_index,
        )
        try:
            in_udp = (
                IP(src=self.pg1.remote_ip4, dst=self.pg0.remote_ip4)
                / UDP(sport=44444, dport=9999)
                / Raw(b"Q" * 12)
            )
            send_out_err = (
                IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4, ttl=64)
                / ICMP(type=3, code=3)
                / IP(bytes(in_udp))
            )
            exp_out_inner = (
                IP(src=self.pg1.remote_ip4, dst="11.11.11.11")
                / UDP(sport=44444, dport=9999)
                / Raw(b"Q" * 12)
            )
            exp_out_err = (
                IP(src="11.11.11.11", dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=3, code=3)
                / IP(bytes(exp_out_inner))
            )
            rx = self.send_and_expect(self.pg0, [p_ether / send_out_err], self.pg1)
            self.validate(rx[0][IP], exp_out_err)
            # Also verify outbound intermediate-router ICMP Time Exceeded (outer.src != inner.dst)
            mid_out_err = (
                IP(src="172.16.99.1", dst=self.pg1.remote_ip4, ttl=64)
                / ICMP(type=11, code=0)
                / IP(bytes(in_udp))
            )
            exp_mid_err = (
                IP(src="172.16.99.1", dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=11, code=0)
                / IP(bytes(exp_out_inner))
            )
            rx = self.send_and_expect(self.pg0, [p_ether / mid_out_err], self.pg1)
            self.validate(rx[0][IP], exp_mid_err)
        finally:
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg1.sw_if_index,
                attachment=PNAT_IP4_OUTPUT,
                binding_index=rv_out.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv_out.binding_index)

        # 3. 5-tuple port-forwarding rule (PNAT_DA | PNAT_DPORT | PNAT_PROTO = 0x4A)
        #    matching ICMP PTB via pnat_icmp4_error_miss_rewrite()
        rv_5t = self.vapi.pnat_binding_add_v2(
            match={"mask": 0x4A, "dst": "10.10.10.10", "proto": 6, "dport": 8443},
            rewrite={"mask": 0xA, "dst": self.pg1.remote_ip4, "dport": 8080},
        )
        self.vapi.pnat_binding_attach(
            sw_if_index=self.pg0.sw_if_index,
            attachment=PNAT_IP4_INPUT,
            binding_index=rv_5t.binding_index,
        )
        try:
            orig_5t = (
                IP(src="10.10.10.10", dst=self.pg0.remote_ip4, flags="DF")
                / TCP(sport=8443, dport=55111, seq=42)
                / Raw(b"P" * 16)
            )
            send_5t_ptb = (
                IP(src="198.18.199.2", dst="10.10.10.10", ttl=64)
                / ICMP(type=3, code=4, nexthopmtu=1400)
                / IP(bytes(orig_5t))
            )
            exp_5t_inner = (
                IP(src=self.pg1.remote_ip4, dst=self.pg0.remote_ip4, flags="DF")
                / TCP(sport=8080, dport=55111, seq=42)
                / Raw(b"P" * 16)
            )
            exp_5t_ptb = (
                IP(src="198.18.199.2", dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=3, code=4, nexthopmtu=1400)
                / IP(bytes(exp_5t_inner))
            )
            rx = self.send_and_expect(self.pg0, [p_ether / send_5t_ptb], self.pg1)
            self.validate(rx[0][IP], exp_5t_ptb)

            # 3b. RFC 792 classic 8-byte truncated TCP quote (ports present, TCP checksum omitted)
            trunc_inner_raw = bytes(IP(bytes(orig_5t)))[:28]
            send_trunc_ptb = (
                IP(src="198.18.199.2", dst="10.10.10.10", ttl=64)
                / ICMP(type=3, code=4, nexthopmtu=1350)
                / Raw(trunc_inner_raw)
            )
            exp_trunc_inner_raw = bytes(IP(bytes(exp_5t_inner)))[:28]
            exp_trunc_ptb = (
                IP(src="198.18.199.2", dst=self.pg1.remote_ip4, ttl=63)
                / ICMP(type=3, code=4, nexthopmtu=1350)
                / Raw(exp_trunc_inner_raw)
            )
            rx = self.send_and_expect(self.pg0, [p_ether / send_trunc_ptb], self.pg1)
            self.validate(rx[0][IP], exp_trunc_ptb)
        finally:
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg0.sw_if_index,
                attachment=PNAT_IP4_INPUT,
                binding_index=rv_5t.binding_index,
            )
            self.vapi.pnat_binding_del(binding_index=rv_5t.binding_index)

    def test_pnat_metrics(self):
        """PNAT opt-in per-binding statseg RX/TX L3 metrics, API, CLI & slot reuse"""
        PNAT_IP4_INPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_INPUT
        PNAT_IP4_OUTPUT = VppEnum.vl_api_pnat_attachment_point_t.PNAT_IP4_OUTPUT

        def sum_combined(path, idx):
            st = self.statistics.get_counter(path)
            return (
                sum(w[idx]["packets"] for w in st),
                sum(w[idx]["bytes"] for w in st),
            )

        def get_epoch(idx):
            return self.statistics.get_counter("/pnat/binding-epoch")[0][idx]

        # 1. Default OFF: config is False, /pnat/binding-* absent from statseg,
        # and empty-pool pnat_bindings_v2_get returns cursor=~0 and 0 details
        self.assertFalse(self.vapi.pnat_get_metrics_config().enable)
        self.assertEqual(self.statistics.ls(["^/pnat/binding-"]), [])
        empty_rv, empty_details = self.vapi.pnat_bindings_v2_get(cursor=0)
        self.assertEqual(empty_rv.retval, 0)
        self.assertEqual(empty_rv.cursor, 0xFFFFFFFF)
        self.assertEqual(empty_details, [])

        # Route private FIP targets 10.20.20.0/24 via pg1
        route = VppIpRoute(
            self,
            "10.20.20.0",
            24,
            [VppRoutePath(self.pg1.remote_ip4, self.pg1.sw_if_index)],
        )
        route.add_vpp_config()

        bindings = []

        def add_and_attach(sw_if_index, attachment, match, rewrite):
            rv = self.vapi.pnat_binding_add_v2(match=match, rewrite=rewrite)
            try:
                self.vapi.pnat_binding_attach(
                    sw_if_index=sw_if_index,
                    attachment=attachment,
                    binding_index=rv.binding_index,
                )
            except Exception:
                self.vapi.pnat_binding_del(binding_index=rv.binding_index)
                raise
            bindings.append((sw_if_index, attachment, rv.binding_index))
            return rv.binding_index

        p_ether_in = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
        p_ether_out = Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)

        try:
            # Two FIPs sharing pg0 (IN + OUT, matching fippipe bidirectional setup)
            fip1_in = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_INPUT,
                {"mask": 0x2, "dst": "10.10.10.11"},
                {"mask": 0x2, "dst": "10.20.20.11"},
            )
            fip1_out = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_OUTPUT,
                {"mask": 0x1, "src": "10.20.20.11"},
                {"mask": 0x1, "src": "10.10.10.11"},
            )
            fip2_in = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_INPUT,
                {"mask": 0x2, "dst": "10.10.10.12"},
                {"mask": 0x2, "dst": "10.20.20.12"},
            )
            fip2_out = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_OUTPUT,
                {"mask": 0x1, "src": "10.20.20.12"},
                {"mask": 0x1, "src": "10.10.10.12"},
            )

            # Pre-enable traffic must NOT allocate /pnat/binding-* counters
            pre_rx = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.11")
                / UDP(sport=40001, dport=8080)
                / Raw(b"A" * 30)
            )
            self.send_and_expect(self.pg0, [p_ether_in / pre_rx], self.pg1)
            self.assertEqual(self.statistics.ls(["^/pnat/binding-"]), [])

            # 2. Enable via Binary API -> statseg populated, v2 dump matches epochs
            self.vapi.pnat_set_metrics_config(enable=True)
            self.assertTrue(self.vapi.pnat_get_metrics_config().enable)
            paths = set(self.statistics.ls(["^/pnat/binding-"]))
            self.assertTrue(
                {
                    "/pnat/binding-rx",
                    "/pnat/binding-tx",
                    "/pnat/binding-epoch",
                }.issubset(paths)
            )

            v2_list = list(self.vapi.vpp.details_iter(self.vapi.pnat_bindings_v2_get))
            v2_by_idx = {d.binding_index: d for d in v2_list}
            self.assertEqual(
                set(v2_by_idx.keys()), {fip1_in, fip1_out, fip2_in, fip2_out}
            )
            for idx in (fip1_in, fip1_out, fip2_in, fip2_out):
                self.assertGreaterEqual(v2_by_idx[idx].epoch, 1)
                self.assertEqual(get_epoch(idx), v2_by_idx[idx].epoch)
                self.assertEqual(sum_combined("/pnat/binding-rx", idx), (0, 0))
                self.assertEqual(sum_combined("/pnat/binding-tx", idx), (0, 0))

            # 3. Multi-FIP shared-interface RX & TX pure L3 byte accounting
            rx1_a = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.11")
                / UDP(sport=50001, dport=9001)
                / Raw(b"B" * 40)
            )
            rx1_b = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.11")
                / UDP(sport=50002, dport=9001)
                / Raw(b"C" * 100)
            )
            rx2_a = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.12")
                / UDP(sport=50003, dport=9002)
                / Raw(b"D" * 64)
            )
            self.send_and_expect(
                self.pg0,
                [p_ether_in / rx1_a, p_ether_in / rx1_b, p_ether_in / rx2_a],
                self.pg1,
            )

            # TX packets leaving pg0 (14B Ethernet rewrite header must be excluded)
            tx1_a = (
                IP(src="10.20.20.11", dst=self.pg0.remote_ip4)
                / UDP(sport=9001, dport=50001)
                / Raw(b"E" * 55)
            )
            tx2_a = (
                IP(src="10.20.20.12", dst=self.pg0.remote_ip4)
                / UDP(sport=9002, dport=50003)
                / Raw(b"F" * 77)
            )
            rx_tx = self.send_and_expect(
                self.pg1, [p_ether_out / tx1_a, p_ether_out / tx2_a], self.pg0
            )
            self.assertEqual(rx_tx[0][IP].src, "10.10.10.11")
            self.assertEqual(rx_tx[1][IP].src, "10.10.10.12")

            exp_rx1_bytes = len(bytes(rx1_a)) + len(bytes(rx1_b))
            exp_rx2_bytes = len(bytes(rx2_a))
            exp_tx1_bytes = len(bytes(tx1_a))
            exp_tx2_bytes = len(bytes(tx2_a))

            self.assertEqual(
                sum_combined("/pnat/binding-rx", fip1_in), (2, exp_rx1_bytes)
            )
            self.assertEqual(sum_combined("/pnat/binding-tx", fip1_in), (0, 0))
            self.assertEqual(
                sum_combined("/pnat/binding-tx", fip1_out), (1, exp_tx1_bytes)
            )
            self.assertEqual(sum_combined("/pnat/binding-rx", fip1_out), (0, 0))
            self.assertEqual(
                sum_combined("/pnat/binding-rx", fip2_in), (1, exp_rx2_bytes)
            )
            self.assertEqual(
                sum_combined("/pnat/binding-tx", fip2_out), (1, exp_tx2_bytes)
            )

            # 4. Fragmented UDP on FIP1 RX -> sum of fragment L3 lengths
            frag_pkt = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.11", id=0x7788)
                / UDP(sport=41000, dport=6871)
                / Raw(b"G" * 1600)
            )
            frags = fragment(frag_pkt, fragsize=1000)
            self.send_and_expect(self.pg0, [p_ether_in / f for f in frags], self.pg1)
            frag_l3_bytes = sum(len(bytes(f)) for f in frags)
            self.assertEqual(
                sum_combined("/pnat/binding-rx", fip1_in),
                (2 + len(frags), exp_rx1_bytes + frag_l3_bytes),
            )

            # 5. Unmatched traffic & truncated UDP drop must NOT increment FIP1
            self.ping_check()
            bad_icmp = IP(
                src=self.pg0.remote_ip4, dst="10.10.10.11", proto=1, len=22
            ) / Raw(b"\x08\x00")
            self.send_and_assert_no_replies(
                self.pg0, [p_ether_in / bad_icmp], "truncated ICMP dropped"
            )
            self.assertEqual(
                sum_combined("/pnat/binding-rx", fip1_in),
                (2 + len(frags), exp_rx1_bytes + frag_l3_bytes),
            )

            # 6. ICMPv4 error 5-tuple miss-rewrite IS counted (on pg1 IN -> pg0)
            bind_5t = add_and_attach(
                self.pg1.sw_if_index,
                PNAT_IP4_INPUT,
                {
                    "mask": 0x4A,
                    "dst": "10.10.10.50",
                    "proto": 6,
                    "dport": 8443,
                },
                {"mask": 0xA, "dst": self.pg0.remote_ip4, "dport": 8080},
            )
            orig_5t = (
                IP(src="10.10.10.50", dst=self.pg1.remote_ip4, flags="DF")
                / TCP(sport=8443, dport=55111, seq=42)
                / Raw(b"P" * 16)
            )
            send_5t_ptb = (
                IP(src="198.18.199.2", dst="10.10.10.50", ttl=64)
                / ICMP(type=3, code=4, nexthopmtu=1400)
                / IP(bytes(orig_5t))
            )
            self.send_and_expect(self.pg1, [p_ether_out / send_5t_ptb], self.pg0)
            self.assertEqual(
                sum_combined("/pnat/binding-rx", bind_5t),
                (1, len(bytes(send_5t_ptb))),
            )

            # 7. CLI show & disable/enable freeze
            cli_metrics = self.vapi.cli("show pnat metrics")
            self.assertIn("enabled", cli_metrics)
            self.assertIn("epoch:", cli_metrics)
            cli_trans = self.vapi.cli("show pnat translations")
            self.assertIn("epoch:", cli_trans)

            cur_rx1 = sum_combined("/pnat/binding-rx", fip1_in)
            self.vapi.cli("set pnat metrics disable")
            self.assertFalse(self.vapi.pnat_get_metrics_config().enable)
            self.send_and_expect(self.pg0, [p_ether_in / rx1_a], self.pg1)
            self.assertEqual(sum_combined("/pnat/binding-rx", fip1_in), cur_rx1)

            self.vapi.cli("set pnat metrics enable")
            self.assertTrue(self.vapi.pnat_get_metrics_config().enable)

            # 8. Slot reuse while enabled & across disable -> del/add -> enable
            old_epoch = get_epoch(fip1_in)
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg0.sw_if_index,
                attachment=PNAT_IP4_INPUT,
                binding_index=fip1_in,
            )
            self.vapi.pnat_binding_del(binding_index=fip1_in)
            bindings.remove((self.pg0.sw_if_index, PNAT_IP4_INPUT, fip1_in))
            self.assertEqual(get_epoch(fip1_in), 0)

            reused = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_INPUT,
                {"mask": 0x2, "dst": "10.10.10.13"},
                {"mask": 0x2, "dst": "10.20.20.13"},
            )
            self.assertEqual(reused, fip1_in)
            new_epoch = get_epoch(reused)
            self.assertGreater(new_epoch, old_epoch)
            self.assertEqual(sum_combined("/pnat/binding-rx", reused), (0, 0))
            self.assertEqual(sum_combined("/pnat/binding-tx", reused), (0, 0))

            rx3 = (
                IP(src=self.pg0.remote_ip4, dst="10.10.10.13")
                / UDP(sport=50010, dport=9003)
                / Raw(b"H" * 20)
            )
            self.send_and_expect(self.pg0, [p_ether_in / rx3], self.pg1)
            self.assertEqual(
                sum_combined("/pnat/binding-rx", reused), (1, len(bytes(rx3)))
            )

            # Slot reuse across disable -> del -> add -> enable
            untouched_epoch = get_epoch(fip2_in)
            untouched_rx = sum_combined("/pnat/binding-rx", fip2_in)
            self.vapi.pnat_set_metrics_config(enable=False)
            self.vapi.pnat_binding_detach(
                sw_if_index=self.pg0.sw_if_index,
                attachment=PNAT_IP4_INPUT,
                binding_index=reused,
            )
            self.vapi.pnat_binding_del(binding_index=reused)
            bindings.remove((self.pg0.sw_if_index, PNAT_IP4_INPUT, reused))
            self.assertEqual(get_epoch(reused), 0)

            reused2 = add_and_attach(
                self.pg0.sw_if_index,
                PNAT_IP4_INPUT,
                {"mask": 0x2, "dst": "10.10.10.14"},
                {"mask": 0x2, "dst": "10.20.20.14"},
            )
            self.assertEqual(reused2, reused)
            self.vapi.pnat_set_metrics_config(enable=True)
            self.assertGreater(get_epoch(reused2), new_epoch)
            self.assertEqual(sum_combined("/pnat/binding-rx", reused2), (0, 0))
            self.assertEqual(get_epoch(fip2_in), untouched_epoch)
            self.assertEqual(sum_combined("/pnat/binding-rx", fip2_in), untouched_rx)
        finally:
            self.vapi.pnat_set_metrics_config(enable=False)
            for sw_if_index, attachment, idx in reversed(bindings):
                self.vapi.pnat_binding_detach(
                    sw_if_index=sw_if_index,
                    attachment=attachment,
                    binding_index=idx,
                )
                self.vapi.pnat_binding_del(binding_index=idx)
            route.remove_vpp_config()


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
