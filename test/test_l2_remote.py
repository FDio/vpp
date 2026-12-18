#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 IPng Networks GmbH
"""L2FIB entries that point at a remote of a P2MP interface"""

import re
import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from framework import VppTestCase
from vpp_papi import VppEnum

NO_REMOTE = 0xFFFFFFFF
NO_SUCH_ENTRY = -6
INVALID_SW_IF_INDEX = -2
INVALID_VALUE = -7

MAC_LOCAL = "02:82:98:00:00:01"
MAC_A = "02:82:98:00:00:0a"
MAC_B = "02:82:98:00:00:0b"


class L2RemoteTestCase(VppTestCase):
    """Bridge domain with pg0, pg1 and pg2"""

    bd_id = 1

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_pg_interfaces(range(4))
        for i in cls.pg_interfaces:
            i.admin_up()

    def setUp(self):
        super().setUp()
        self.remotes = []
        self.vapi.bridge_domain_add_del_v2(
            bd_id=self.bd_id, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.bd_itfs = self.pg_interfaces[:3]
        for i in self.bd_itfs:
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=self.bd_id
            )

    def tearDown(self):
        if not self.vpp_dead:
            for r in self.remotes:
                self.vapi.cli(f"test l2fib remote del {r}")
            for i in self.bd_itfs:
                self.vapi.cli(f"test l2fib rx-remote {i.name} disable")
                self.vapi.sw_interface_set_l2_bridge(
                    rx_sw_if_index=i.sw_if_index, bd_id=self.bd_id, enable=0
                )
            self.vapi.cli("clear l2fib")
            self.vapi.bridge_domain_add_del_v2(bd_id=self.bd_id, is_add=0)
        super().tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show l2fib all"))

    def add_remote(self, itf, opaque=0):
        r = int(self.vapi.cli(f"test l2fib remote add {itf.name} opaque {opaque}"))
        self.remotes.append(r)
        return r

    def del_remote(self, index):
        self.remotes.remove(index)
        self.vapi.cli(f"test l2fib remote del {index}")

    def add_mac(self, mac, remote=NO_REMOTE, itf=None, static=True, **kwargs):
        args = {"mac": mac, "bd_id": self.bd_id, "static_mac": static}
        if itf:
            args["sw_if_index"] = itf.sw_if_index
        return self.vapi.l2fib_add_del_v2(
            remote_index=remote, is_add=1, **args, **kwargs
        )

    def entries(self):
        return {str(e.mac): e for e in self.vapi.l2_fib_table_v2_dump(bd_id=self.bd_id)}

    def send(self, src_itf, src, dst, expected, count=1):
        """Send frames and check that exactly these interfaces get them"""
        p = (
            Ether(src=src, dst=dst)
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 64)
        )
        src_itf.add_stream([p] * count)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        for i in expected:
            for rx in i.get_capture(count):
                self.assertEqual(rx[Ether].dst, dst)
        for i in self.pg_interfaces:
            if i not in expected:
                i.assert_nothing_captured()

    def flooded(self, src_itf):
        return [i for i in self.bd_itfs if i != src_itf]

    def wait_gone(self, mac):
        for _ in range(50):
            if mac not in self.entries():
                return
            self.virtual_sleep(0.1)
        self.fail(f"{mac} still in the L2FIB")

    def wait_scan(self):
        """A learned MAC is gone once a scan that started after now is done"""
        mac = "02:82:98:00:00:ff"
        self.send(self.pg0, mac, "02:82:98:00:00:fe", self.flooded(self.pg0))
        self.assertIn(mac, self.entries())
        self.vapi.l2fib_flush_int(self.pg0.sw_if_index)
        self.wait_gone(mac)
        self.virtual_sleep(0.5)


class TestL2Remote(L2RemoteTestCase):
    """L2FIB remotes"""

    def test_forward(self):
        """A REMOTE entry forwards to its remote's interface"""
        r1 = self.add_remote(self.pg1, 11)
        r2 = self.add_remote(self.pg2, 22)
        self.assertEqual(self.add_mac(MAC_A, r1).retval, 0)
        self.add_mac(MAC_B, r2)
        # more than one batch, to cover both loops of the node
        self.send(self.pg0, MAC_LOCAL, MAC_A, [self.pg1], 67)
        self.send(self.pg0, MAC_LOCAL, MAC_B, [self.pg2], 67)

        # a plain entry in the same BD, and the MAC learned on pg0
        self.add_mac("02:82:98:00:00:0c", itf=self.pg2)
        self.send(self.pg0, MAC_LOCAL, "02:82:98:00:00:0c", [self.pg2], 67)
        self.send(self.pg1, "02:82:98:00:00:0d", MAC_LOCAL, [self.pg0], 67)

        trace = self.vapi.cli("show trace")
        self.assertIn("l2-fwd", trace)

    def test_hairpin(self):
        """A frame is not sent back to the interface of the remote"""
        self.add_mac(MAC_A, self.add_remote(self.pg1))
        before = self.statistics.get_err_counter("/err/l2-fwd/Reflection Drop")
        self.send(self.pg1, MAC_LOCAL, MAC_A, [])
        after = self.statistics.get_err_counter("/err/l2-fwd/Reflection Drop")
        self.assertEqual(after, before + 1)

    def test_delete_remote(self):
        """MACs of a deleted remote go away, static ones too"""
        r = self.add_remote(self.pg1)
        other = self.add_remote(self.pg1)
        self.add_mac(MAC_A, r, static=True)
        self.add_mac(MAC_B, r, static=False)
        self.add_mac("02:82:98:00:00:0c", other)
        self.del_remote(r)
        self.send(self.pg0, MAC_LOCAL, MAC_A, self.flooded(self.pg0))
        self.wait_gone(MAC_A)
        self.wait_gone(MAC_B)
        self.send(self.pg0, MAC_LOCAL, MAC_A, self.flooded(self.pg0))
        self.send(self.pg0, MAC_LOCAL, "02:82:98:00:00:0c", [self.pg1])

    def test_flush_remote(self):
        """Flushing a remote removes only its MACs, and it stays usable"""
        r = self.add_remote(self.pg1)
        other = self.add_remote(self.pg1)
        self.add_mac(MAC_A, r)
        self.add_mac(MAC_B, other)
        self.vapi.cli(f"test l2fib remote flush {r}")
        self.wait_gone(MAC_A)
        self.assertIn(MAC_B, self.entries())
        self.add_mac(MAC_A, r)
        self.send(self.pg0, MAC_LOCAL, MAC_A, [self.pg1])

    def test_static_survives_flush(self):
        """Interface and BD flushes do not remove provisioned remote MACs"""
        r = self.add_remote(self.pg1)
        self.add_mac(MAC_A, r, static=True)
        self.add_mac(MAC_B, r, static=False)
        self.vapi.l2fib_flush_int(self.pg1.sw_if_index)
        self.vapi.l2fib_flush_bd(self.bd_id)
        self.vapi.l2fib_flush_all()
        self.pg1.admin_down()
        self.pg1.admin_up()
        self.wait_scan()
        for mac in (MAC_A, MAC_B):
            self.assertEqual(self.entries()[mac].remote_index, r)
            self.send(self.pg0, MAC_LOCAL, mac, [self.pg1])

    def test_learn_count(self):
        """Removing provisioned remote MACs does not upset the learn count"""
        r = self.add_remote(self.pg1)
        for i in range(20):
            self.add_mac(f"02:82:98:00:01:{i:02x}", r)
        self.del_remote(r)
        self.wait_gone("02:82:98:00:01:13")
        self.wait_scan()
        self.assertRegex(self.vapi.cli("show l2fib"), r"no l2fib|entries: \d+/0 ")
        self.send(self.pg0, MAC_B, MAC_A, self.flooded(self.pg0))
        self.assertIn(MAC_B, self.entries())

    def test_quarantine(self):
        """A freed remote is not reused before a scan has run"""
        r = self.add_remote(self.pg1)
        self.add_mac(MAC_A, r)
        self.del_remote(r)
        out = self.vapi.cli(f"test l2fib remote flap {self.pg2.name} count 300")
        self.assertIn("300 distinct", out)
        self.send(self.pg0, MAC_LOCAL, MAC_A, self.flooded(self.pg0))
        self.wait_scan()

        # all 301 slots are free again, so none of these is a new one
        for _ in range(301):
            self.assertLess(self.add_remote(self.pg1), 400)
        self.send(self.pg0, MAC_LOCAL, MAC_A, self.flooded(self.pg0))

    def test_api(self):
        """API add, dump, delete and errors"""
        r = self.add_remote(self.pg1)
        self.assertEqual(self.add_mac(MAC_A, r).retval, 0)
        self.add_mac(MAC_B, itf=self.pg2)

        e = self.entries()[MAC_A]
        self.assertEqual(
            (e.remote_index, e.sw_if_index, e.static_mac),
            (r, self.pg1.sw_if_index, True),
        )
        e = self.entries()[MAC_B]
        self.assertEqual(
            (e.remote_index, e.sw_if_index), (NO_REMOTE, self.pg2.sw_if_index)
        )

        # the old dump shows the interface
        old = {str(e.mac): e for e in self.vapi.l2_fib_table_dump(bd_id=self.bd_id)}
        self.assertEqual(old[MAC_A].sw_if_index, self.pg1.sw_if_index)

        bad = {"mac": MAC_A, "bd_id": self.bd_id, "remote_index": r}
        unbridged = self.add_remote(self.pg3)
        for args, rv in (
            ({"filter_mac": 1}, INVALID_VALUE),
            ({"bvi_mac": 1}, INVALID_VALUE),
            ({"bd_id": 99}, NO_SUCH_ENTRY),
            ({"remote_index": 123456}, NO_SUCH_ENTRY),
            ({"remote_index": unbridged}, INVALID_SW_IF_INDEX),
            ({"remote_index": NO_REMOTE, "sw_if_index": 999}, INVALID_SW_IF_INDEX),
            ({"remote_index": r + 1, "is_add": 0}, NO_SUCH_ENTRY),
        ):
            with self.vapi.assert_negative_api_retval():
                reply = self.vapi.l2fib_add_del_v2(**{**bad, **args})
                self.assertEqual(reply.retval, rv, args)

        # a freed remote is refused, also while it is in quarantine
        freed = self.add_remote(self.pg1)
        self.del_remote(freed)
        with self.vapi.assert_negative_api_retval():
            self.add_mac(MAC_B, freed)

        # delete: by remote, and by the old message with the interface
        self.vapi.l2fib_add_del_v2(
            mac=MAC_A, bd_id=self.bd_id, remote_index=r, is_add=0
        )
        self.assertNotIn(MAC_A, self.entries())
        self.add_mac(MAC_A, r)
        with self.vapi.assert_negative_api_retval():
            self.vapi.l2fib_add_del(
                mac=MAC_A, bd_id=self.bd_id, sw_if_index=self.pg2.sw_if_index, is_add=0
            )
        self.vapi.l2fib_add_del(
            mac=MAC_A, bd_id=self.bd_id, sw_if_index=self.pg1.sw_if_index, is_add=0
        )
        self.assertNotIn(MAC_A, self.entries())

    def test_cli(self):
        """CLI add and show"""
        r = self.add_remote(self.pg1)
        self.vapi.cli(f"l2fib add {MAC_A} {self.bd_id} remote {r} static")
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{self.pg1.name}@{r}\b")
        self.assertTrue(self.entries()[MAC_A].static_mac)
        out = self.vapi.cli_return_response(
            f"l2fib add {MAC_A} {self.bd_id} remote 123456"
        )
        self.assertNotEqual(out.retval, 0)

    def test_show_remote(self):
        """CLI show remotes, and the MACs behind one"""

        def show(r):
            return self.vapi.cli(f"show l2fib remote {r}")

        def row(r, seq, opaque, itf):
            return rf"(?m)^ +{r} +{seq} +{opaque} +active +{itf.name}@{r}\b"

        # a remote with the index of an interface that has a MAC too
        r1 = self.pg2.sw_if_index
        for _ in range(1000):
            if self.add_remote(self.pg1, opaque=7) == r1:
                break
        self.assertIn(r1, self.remotes)
        r2 = self.add_remote(self.pg2, opaque=8)
        plain = "02:82:98:00:00:0c"
        self.add_mac(MAC_A, r1)
        self.add_mac(MAC_B, r2)
        self.add_mac(plain, itf=self.pg2)

        seq1 = int(re.search(rf"(?m)^ +{r1} +(\d+) ", show(r1)).group(1))
        out = self.vapi.cli("show l2fib remote")
        self.assertRegex(out, row(r1, seq1, 7, self.pg1))
        self.assertRegex(out, row(r2, r"\d+", 8, self.pg2))
        self.assertNotIn(MAC_A, out)

        out = show(r1)
        self.assertRegex(out, row(r1, seq1, 7, self.pg1))
        self.assertIn(MAC_A, out)
        for s in (MAC_B, plain, f"{self.pg2.name}@{r2}"):
            self.assertNotIn(s, out)

        # a flush increments the sequence number and removes the MAC
        self.vapi.cli(f"test l2fib remote flush {r1}")
        self.wait_gone(MAC_A)
        out = show(r1)
        self.assertRegex(out, row(r1, (seq1 + 1) % 256, 7, self.pg1))
        self.assertNotIn(MAC_A, out)

        # a deleted remote is gone after a scan
        self.del_remote(r2)
        self.wait_scan()
        out = self.vapi.cli_return_response(f"show l2fib remote {r2}")
        self.assertNotEqual(out.retval, 0)
        self.assertNotIn(f"@{r2} ", self.vapi.cli("show l2fib remote"))

    def rx_remote(self, itf, remote):
        self.vapi.cli(f"test l2fib rx-remote {itf.name} {remote}")

    def test_learn(self):
        """Learn, move and flush MACs behind remotes"""
        r1 = self.add_remote(self.pg1)
        r2 = self.add_remote(self.pg1)
        moves = "/err/l2-learn/L2 mac moves"

        def learn(itf, remote, n_moves):
            if remote != NO_REMOTE:
                self.rx_remote(itf, remote)
            before = self.statistics.get_err_counter(moves)
            self.send(itf, MAC_A, MAC_B, self.flooded(itf))
            self.assertEqual(self.statistics.get_err_counter(moves), before + n_moves)
            # now known, so a burst moves nothing
            self.send(itf, MAC_A, MAC_B, self.flooded(itf), 67)
            self.assertEqual(self.statistics.get_err_counter(moves), before + n_moves)
            self.vapi.cli(f"test l2fib rx-remote {itf.name} disable")
            e = self.entries()[MAC_A]
            self.assertEqual((e.remote_index, e.sw_if_index), (remote, itf.sw_if_index))

        learn(self.pg1, r1, 0)
        self.send(self.pg0, MAC_LOCAL, MAC_A, [self.pg1])
        # to another remote on the same interface, to plain entries, and back
        learn(self.pg1, r2, 1)
        learn(self.pg1, NO_REMOTE, 1)
        learn(self.pg2, NO_REMOTE, 1)
        learn(self.pg1, r1, 1)

        # a learned MAC follows its remote, its interface and its BD
        for flush in (
            lambda: self.vapi.cli(f"test l2fib remote flush {r1}"),
            lambda: self.vapi.l2fib_flush_int(self.pg1.sw_if_index),
            lambda: self.vapi.l2fib_flush_bd(self.bd_id),
        ):
            flush()
            self.wait_gone(MAC_A)
            learn(self.pg1, r1, 0)

    def test_learn_same_index(self):
        """An interface and a remote with the same index are not confused"""
        itf = self.pg1
        r = itf.sw_if_index
        for _ in range(1000):
            if self.add_remote(itf) == r:
                break
        self.assertIn(r, self.remotes)
        for remote in (r, NO_REMOTE, r):
            if remote == NO_REMOTE:
                self.vapi.cli(f"test l2fib rx-remote {itf.name} disable")
            else:
                self.rx_remote(itf, remote)
            self.send(itf, MAC_A, MAC_B, self.flooded(itf))
            self.assertEqual(self.entries()[MAC_A].remote_index, remote)

    def test_learn_static(self):
        """A static remote MAC does not move, a provisioned one does"""
        r = self.add_remote(self.pg1)
        self.add_mac(MAC_A, r, static=True)
        self.send(self.pg2, MAC_A, MAC_B, [])
        self.assertEqual(self.entries()[MAC_A].remote_index, r)
        self.add_mac(MAC_A, r, static=False)
        self.send(self.pg2, MAC_A, MAC_B, self.flooded(self.pg2))
        self.assertEqual(self.entries()[MAC_A].remote_index, NO_REMOTE)

    def test_learn_bad_remote(self):
        """Metadata that is no remote of the input interface is ignored"""
        for remote in (self.add_remote(self.pg2), 123456, 0xFFFFFFFE):
            self.rx_remote(self.pg1, remote)
            self.send(self.pg1, MAC_A, MAC_B, self.flooded(self.pg1))
            e = self.entries()[MAC_A]
            self.assertEqual(
                (e.remote_index, e.sw_if_index), (NO_REMOTE, self.pg1.sw_if_index)
            )

    def test_mac_events(self):
        """MAC events report the interface of a remote"""
        action = VppEnum.vl_api_mac_event_action_t
        r = self.add_remote(self.pg1)
        self.add_mac(MAC_B, r)

        def events(want):
            got = []
            for _ in range(50):
                for e in self.vapi.collect_events():
                    got += [e.mac[i] for i in range(e.n_macs)]
                if any(m.action == want for m in got):
                    return got
                self.virtual_sleep(0.1)
            self.fail(f"no event {want}")

        self.vapi.want_l2_macs_events2()
        try:
            self.rx_remote(self.pg1, r)
            self.send(self.pg1, MAC_A, MAC_LOCAL, self.flooded(self.pg1))
            got = events(action.MAC_EVENT_ACTION_API_ADD)
            self.del_remote(r)
            got += events(action.MAC_EVENT_ACTION_API_DELETE)
        finally:
            self.vapi.want_l2_macs_events2(enable_disable=0)

        # the provisioned MAC_B was never reported
        self.assertEqual({str(m.mac_addr) for m in got}, {MAC_A})
        self.assertEqual({m.sw_if_index for m in got}, {self.pg1.sw_if_index})
        self.assertNotIn(MAC_B, self.entries())


class TestL2RemotePool(L2RemoteTestCase):
    """L2FIB remote pool growth"""

    extra_vpp_config = ["l2fib", "{", "remote-pool-size", "2", "}"]

    def test_grow(self):
        """The pool grows, and entries from before still work"""
        self.add_mac(MAC_A, self.add_remote(self.pg1))
        for _ in range(100):
            last = self.add_remote(self.pg2)
            if "remote pool full" in self.vapi.cli("show logging"):
                break
        else:
            self.fail("the pool did not grow")
        self.add_mac(MAC_B, last)
        self.send(self.pg0, MAC_LOCAL, MAC_A, [self.pg1])
        self.send(self.pg0, MAC_LOCAL, MAC_B, [self.pg2])


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
