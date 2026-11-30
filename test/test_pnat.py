#!/usr/bin/env python3
"""Policy 1:1 NAT functional tests"""

import unittest
from scapy.layers.inet import Ether, IP, TCP, UDP, ICMP, fragment
from scapy.packet import Raw
from framework import VppTestCase
from asfframework import VppTestRunner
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


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
