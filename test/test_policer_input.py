#!/usr/bin/env python3
# Copyright (c) 2021 Graphiant, Inc.

import unittest
from config import config
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import ICMPv6ND_RA
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw
from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_acl import AclRule, VppAcl, VppAclInterface
from vpp_ip import VppIpPuntPolicer
from vpp_l2 import L2_PORT_TYPE
from vpp_lo_interface import VppLoInterface
from vpp_papi import VppEnum
from vpp_policer import VppPolicer, PolicerAction, Dir
from vpp_sub_interface import L2_VTR_OP, VppDot1QSubint

NUM_PKTS = 67


@unittest.skipIf("policer" in config.excluded_plugins, "Exclude Policer plugin tests")
class TestPolicerInput(VppTestCase):
    """Policer on an interface"""

    vpp_worker_count = 2

    def setUp(self):
        super(TestPolicerInput, self).setUp()

        self.create_pg_interfaces(range(2))
        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()

        self.pkt = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 100)
        )

    def tearDown(self):
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.admin_down()
        super(TestPolicerInput, self).tearDown()

    def policer_interface_test(self, dir: Dir):
        pkts = self.pkt * NUM_PKTS

        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        sw_if_index = self.pg0.sw_if_index if dir == Dir.RX else self.pg1.sw_if_index

        # Start policing on pg0
        policer.apply_vpp_config(sw_if_index, dir, True)

        rx = self.send_and_expect(self.pg0, pkts, self.pg1, worker=0)
        stats = policer.get_stats()

        # Single rate, 2 colour policer - expect conform, violate but no exceed
        self.assertGreater(stats["conform_packets"], 0)
        self.assertEqual(stats["exceed_packets"], 0)
        self.assertGreater(stats["violate_packets"], 0)

        # Stop policing on pg0
        policer.apply_vpp_config(sw_if_index, dir, False)

        rx = self.send_and_expect(self.pg0, pkts, self.pg1, worker=0)

        statsnew = policer.get_stats()

        # No new packets counted
        self.assertEqual(stats, statsnew)

        policer.remove_vpp_config()

    def test_policer_input(self):
        """Input Policing"""
        self.policer_interface_test(Dir.RX)

    def test_policer_output(self):
        """Output Policing"""
        self.policer_interface_test(Dir.TX)

    def test_policer_reset(self):
        """Policer reset bucket"""
        pkts = self.pkt * NUM_PKTS

        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            1,
            0,
            10000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Start policing on pg0
        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, True)

        self.send_and_expect(self.pg0, pkts, self.pg1, worker=0)
        details = policer.get_details()

        self.assertGreater(details.current_limit, details.current_bucket)

        self.send_and_expect(self.pg0, pkts, self.pg1, worker=0)
        self.vapi.policer_reset(policer_index=policer.policer_index)
        details = policer.get_details()

        self.assertEqual(details.current_limit, details.current_bucket)

        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, False)

        policer.remove_vpp_config()

    def test_policer_update(self):
        """Policer update"""
        pkts = self.pkt * NUM_PKTS

        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            1,
            0,
            10000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Start policing on pg0
        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, True)

        self.send_and_expect(self.pg0, pkts, self.pg1, worker=0)
        details_before = policer.get_details()

        self.assertGreater(details_before.current_limit, details_before.current_bucket)

        policer.cir = 8000
        policer.commited_burst = 100000
        policer.update()

        details_after = policer.get_details()

        self.assertGreater(details_after.cir, details_before.cir)
        self.assertGreater(details_after.cb, details_before.cb)

        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, False)

        policer.remove_vpp_config()

    def policer_handoff_test(self, dir: Dir):
        pkts = self.pkt * NUM_PKTS

        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol2",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        sw_if_index = self.pg0.sw_if_index if dir == Dir.RX else self.pg1.sw_if_index

        # Bind the policer to worker 1
        policer.bind_vpp_config(1, True)

        # Start policing on pg0
        policer.apply_vpp_config(sw_if_index, dir, True)

        for worker in [0, 1]:
            self.send_and_expect(self.pg0, pkts, self.pg1, worker=worker)
            self.logger.debug(self.vapi.cli("show trace max 100"))

        stats = policer.get_stats()
        stats0 = policer.get_stats(worker=0)
        stats1 = policer.get_stats(worker=1)

        # Worker 1, should have done all the policing
        self.assertEqual(stats, stats1)

        # Worker 0, should have handed everything off
        self.assertEqual(stats0["conform_packets"], 0)
        self.assertEqual(stats0["exceed_packets"], 0)
        self.assertEqual(stats0["violate_packets"], 0)

        # Unbind the policer from worker 1 and repeat
        policer.bind_vpp_config(1, False)
        for worker in [0, 1]:
            self.send_and_expect(self.pg0, pkts, self.pg1, worker=worker)
            self.logger.debug(self.vapi.cli("show trace max 100"))

        # The policer should auto-bind to worker 0 when packets arrive
        stats = policer.get_stats()

        # The 2 workers should now have policed the same amount
        stats = policer.get_stats()
        stats0 = policer.get_stats(worker=0)
        stats1 = policer.get_stats(worker=1)

        self.assertGreater(stats0["conform_packets"], 0)
        self.assertEqual(stats0["exceed_packets"], 0)
        self.assertGreater(stats0["violate_packets"], 0)

        self.assertGreater(stats1["conform_packets"], 0)
        self.assertEqual(stats1["exceed_packets"], 0)
        self.assertGreater(stats1["violate_packets"], 0)

        self.assertEqual(
            stats0["conform_packets"] + stats1["conform_packets"],
            stats["conform_packets"],
        )

        self.assertEqual(
            stats0["violate_packets"] + stats1["violate_packets"],
            stats["violate_packets"],
        )

        # Stop policing on pg0
        policer.apply_vpp_config(sw_if_index, dir, False)

        policer.remove_vpp_config()

    def test_policer_del_while_bound(self):
        """Delete policer while bound to interface"""
        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Apply policer to pg0 RX
        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, True)

        # Attempt to delete while applied — must fail
        with self.assertRaises(Exception):
            policer.remove_vpp_config()

        # Policer should still exist
        self.assertTrue(policer.query_vpp_config())

        # Unapply from interface
        policer.apply_vpp_config(self.pg0.sw_if_index, Dir.RX, False)

        # Now delete should succeed
        policer.remove_vpp_config()

        # Policer should be gone
        self.assertFalse(policer.query_vpp_config())

    def test_policer_del_while_bound_output(self):
        """Delete policer while bound to output interface"""
        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Apply policer to pg1 TX
        policer.apply_vpp_config(self.pg1.sw_if_index, Dir.TX, True)

        # Attempt to delete while applied — must fail
        with self.assertRaises(Exception):
            policer.remove_vpp_config()

        # Policer should still exist
        self.assertTrue(policer.query_vpp_config())

        # Unapply from interface
        policer.apply_vpp_config(self.pg1.sw_if_index, Dir.TX, False)

        # Now delete should succeed
        policer.remove_vpp_config()

        # Policer should be gone
        self.assertFalse(policer.query_vpp_config())

    def test_policer_unapply_never_applied(self):
        """Unapply policer from interface that was never applied"""
        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol1",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Create a loopback interface that has never had a policer applied.
        loop0 = self.vapi.create_loopback()

        with self.vapi.assert_negative_api_retval():
            self.vapi.policer_input_v2(
                policer_index=policer.policer_index,
                sw_if_index=loop0.sw_if_index,
                apply=False,
            )

        self.vapi.delete_loopback(sw_if_index=loop0.sw_if_index)
        policer.remove_vpp_config()

    def test_policer_handoff_input(self):
        """Worker thread handoff policer input"""
        self.policer_handoff_test(Dir.RX)

    def test_policer_handoff_output(self):
        """Worker thread handoff policer output"""
        self.policer_handoff_test(Dir.TX)

    def policer_del_while_punt(self, is_ip6):
        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        policer = VppPolicer(
            self,
            "pol-punt",
            80,
            0,
            1000,
            0,
            conform_action=action_tx,
            exceed_action=action_tx,
            violate_action=action_tx,
        )
        policer.add_vpp_config()

        # Apply as punt policer
        punt_policer = VppIpPuntPolicer(self, policer.policer_index, is_ip6=is_ip6)
        punt_policer.add_vpp_config()

        # Attempt to delete policer while in use — should fail
        with self.vapi.assert_negative_api_retval():
            self.vapi.policer_del(policer_index=policer.policer_index)

        # Remove punt policer, then delete should succeed
        punt_policer.remove_vpp_config()
        policer.remove_vpp_config()

    def test_policer_del_while_punt_ip4(self):
        """Delete policer while used by IPv4 punt policing"""
        self.policer_del_while_punt(is_ip6=False)

    def test_policer_del_while_punt_ip6(self):
        """Delete policer while used by IPv6 punt policing"""
        self.policer_del_while_punt(is_ip6=True)

    def policer_punt_replace_test(self, is_ip6):
        action_tx = PolicerAction(
            VppEnum.vl_api_sse2_qos_action_type_t.SSE2_QOS_ACTION_API_TRANSMIT, 0
        )
        p1, p2 = [
            VppPolicer(
                self,
                name,
                80,
                0,
                1000,
                0,
                conform_action=action_tx,
                exceed_action=action_tx,
                violate_action=action_tx,
            ).add_vpp_config()
            for name in ("pol-punt1", "pol-punt2")
        ]

        # Attach P1, then replace it with P2 without removing punt policing.
        punt_p1 = VppIpPuntPolicer(self, p1.policer_index, is_ip6=is_ip6)
        punt_p1.add_vpp_config()
        punt_p2 = VppIpPuntPolicer(self, p2.policer_index, is_ip6=is_ip6)
        punt_p2.add_vpp_config()

        # Replacement must release P1 so it can be deleted immediately.
        p1.remove_vpp_config()
        self.assertFalse(p1.query_vpp_config())

        # P2 must remain protected until punt policing is removed.
        with self.vapi.assert_negative_api_retval():
            self.vapi.policer_del(policer_index=p2.policer_index)

        punt_p2.remove_vpp_config()
        p2.remove_vpp_config()
        self.assertFalse(p2.query_vpp_config())

    def test_policer_del_after_punt_replace_ip4(self):
        """Delete policer after IPv4 punt policing replaces it"""
        self.policer_punt_replace_test(is_ip6=False)

    def test_policer_del_after_punt_replace_ip6(self):
        """Delete policer after IPv6 punt policing replaces it"""
        self.policer_punt_replace_test(is_ip6=True)


@unittest.skipIf("policer" in config.excluded_plugins, "Exclude Policer plugin tests")
class TestPolicerL2Handoff(VppTestCase):
    """L2 policer worker thread handoff"""

    vpp_worker_count = 2
    BD_ID = 1
    VLAN = 30

    def setUp(self):
        super(TestPolicerL2Handoff, self).setUp()
        self.create_pg_interfaces(range(2))
        for i in self.pg_interfaces:
            i.admin_up()

        # pg0 is untagged, pg1 carries a single 802.1Q tag that VPP pops on
        # input and pushes on output.
        self.subif = VppDot1QSubint(self, self.pg1, self.VLAN)
        self.subif.admin_up()
        self.subif.set_vtr(L2_VTR_OP.L2_POP_1, tag=self.VLAN)
        for i in (self.pg0, self.subif):
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=self.BD_ID
            )

        self.pkt = (
            Ether(src=self.pg0.remote_mac, dst=self.pg1.remote_mac)
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=1234, dport=1234)
            / Raw(b"\xa5" * 1000)
        )
        # Teach the bridge where the destination is, so nothing is flooded.
        self.send_and_expect(
            self.pg1,
            Ether(src=self.pg1.remote_mac, dst=self.pg0.remote_mac)
            / Dot1Q(vlan=self.VLAN)
            / IP(src="10.0.0.2", dst="10.0.0.1")
            / UDP(sport=1234, dport=1234),
            self.pg0,
            worker=0,
        )

    def tearDown(self):
        for i in (self.pg0, self.subif):
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=i.sw_if_index, bd_id=self.BD_ID, enable=0
            )
        self.subif.remove_vpp_config()
        for i in self.pg_interfaces:
            i.admin_down()
        super(TestPolicerL2Handoff, self).tearDown()

    def add_policer(self, cir=80, burst=10000, violate_drop=False):
        action = VppEnum.vl_api_sse2_qos_action_type_t
        tx = PolicerAction(action.SSE2_QOS_ACTION_API_TRANSMIT, 0)
        drop = PolicerAction(action.SSE2_QOS_ACTION_API_DROP, 0)
        return VppPolicer(
            self,
            "l2-pol",
            cir,
            0,
            burst,
            0,
            conform_action=tx,
            exceed_action=tx,
            violate_action=drop if violate_drop else tx,
        ).add_vpp_config()

    def sw_if_index(self, dir: Dir):
        return self.pg0.sw_if_index if dir == Dir.RX else self.subif.sw_if_index

    def send(self, worker, n_rx=None):
        """Bridge a burst, every packet must leave with exactly one tag"""
        rx = self.send_and_expect(
            self.pg0, self.pkt * NUM_PKTS, self.pg1, worker=worker, n_rx=n_rx
        )
        for p in rx:
            self.assertEqual(p[Dot1Q].vlan, self.VLAN)
            self.assertFalse(p[Dot1Q].payload.haslayer(Dot1Q))
            self.assertEqual(p[IP].dst, "10.0.0.2")
            self.assertEqual(p[Raw].load, self.pkt[Raw].load)
        return self.vapi.cli("show trace max 1000")

    def check_owner(self, policer, worker, n_packets):
        """All the policing was done by one worker"""
        stats = policer.get_stats()
        self.assertEqual(stats, policer.get_stats(worker=worker))
        self.assertEqual(stats["conform_packets"] + stats["violate_packets"], n_packets)

    def l2_handoff_test(self, dir: Dir):
        handoff = "l2-policer-%s-handoff" % ("input" if dir == Dir.RX else "output")

        policer = self.add_policer()
        policer.apply_vpp_config(self.sw_if_index(dir), dir, True)

        for owner in (1, 0):
            other = 1 - owner

            # Bound to a worker that has not seen this traffic yet
            policer.update()
            policer.bind_vpp_config(owner, True)
            self.assertIn(handoff, self.send(other))
            self.assertNotIn(handoff, self.send(owner))
            self.check_owner(policer, owner, 2 * NUM_PKTS)

            # Unbound, the first worker to police a packet becomes the owner
            policer.update()
            self.assertNotIn(handoff, self.send(owner))
            self.assertIn(handoff, self.send(other))
            self.check_owner(policer, owner, 2 * NUM_PKTS)

        policer.apply_vpp_config(self.sw_if_index(dir), dir, False)
        policer.remove_vpp_config()

    def test_l2_handoff_input(self):
        """L2 input policer handoff between workers"""
        self.l2_handoff_test(Dir.RX)

    def test_l2_handoff_output(self):
        """L2 output policer handoff between workers"""
        self.l2_handoff_test(Dir.TX)

    @unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
    def test_l2_handoff_output_acl(self):
        """L2 output policer handoff after an output ACL"""
        acl = VppAcl(self, [AclRule(is_permit=1, proto=17)]).add_vpp_config()
        acl_if = VppAclInterface(
            self, sw_if_index=self.subif.sw_if_index, n_input=0, acls=[acl]
        ).add_vpp_config()

        self.l2_handoff_test(Dir.TX)

        acl_if.remove_vpp_config()
        acl.remove_vpp_config()

    def l2_rate_test(self, dir: Dir):
        # The bucket regains a packet in 8 seconds
        n_conform = 10
        policer = self.add_policer(
            cir=1, burst=n_conform * (len(self.pkt) + 4), violate_drop=True
        )
        policer.apply_vpp_config(self.sw_if_index(dir), dir, True)
        policer.bind_vpp_config(1, True)

        # The workers share one bucket: worker 0 empties it for worker 1
        self.send(0, n_rx=n_conform)
        self.pg_send(self.pg0, self.pkt * NUM_PKTS, worker=1)
        self.pg1.assert_nothing_captured()
        self.assertEqual(policer.get_stats()["conform_packets"], n_conform)
        self.check_owner(policer, 1, 2 * NUM_PKTS)

        policer.apply_vpp_config(self.sw_if_index(dir), dir, False)
        policer.remove_vpp_config()

    def test_l2_handoff_rate_input(self):
        """L2 input policer rate is shared by the workers"""
        self.l2_rate_test(Dir.RX)

    def test_l2_handoff_rate_output(self):
        """L2 output policer rate is shared by the workers"""
        self.l2_rate_test(Dir.TX)

    def test_l2_main_thread_origin(self):
        """L2 output policer is not owned by the main thread"""
        bvi = VppLoInterface(self)
        bvi.admin_up()
        bvi.config_ip6()
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=bvi.sw_if_index,
            bd_id=self.BD_ID,
            port_type=L2_PORT_TYPE.BVI,
        )
        policer = self.add_policer()
        policer.apply_vpp_config(self.subif.sw_if_index, Dir.TX, True)

        # Router advertisements are built and sent by the main thread
        self.pg_enable_capture([self.pg1])
        bvi.ip6_ra_config(no=1, suppress=1)
        rx = self.pg1.wait_for_packet(
            20, filter_out_fn=lambda p: not p.haslayer(ICMPv6ND_RA)
        )
        self.assertEqual(rx[Dot1Q].vlan, self.VLAN)
        bvi.ip6_ra_config(suppress=1)

        # Policed by the first worker, the main thread has only handed it off
        stats = policer.get_stats()
        self.assertGreater(stats["conform_packets"], 0)
        self.assertEqual(stats, policer.get_stats(worker=0))

        # ... and is not in the path of the workers' traffic
        self.assertIn("l2-policer-output-handoff", self.send(1))
        stats = policer.get_stats()
        self.assertGreater(stats["violate_packets"], 0)
        self.assertEqual(stats, policer.get_stats(worker=0))

        policer.apply_vpp_config(self.subif.sw_if_index, Dir.TX, False)
        policer.remove_vpp_config()
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=bvi.sw_if_index,
            bd_id=self.BD_ID,
            port_type=L2_PORT_TYPE.BVI,
            enable=0,
        )
        bvi.unconfig_ip6()
        bvi.remove_vpp_config()

    def l2_detach_test(self, dir: Dir):
        """Reconfigure the policer with packets waiting in the handoff queue"""
        for worker in (0, 1):
            self.vapi.cli(
                "packet-generator new { name detach-%d limit -1 worker %d "
                "node ethernet-input interface pg0 size 128-128 "
                "data { IP4: %s -> %s UDP: 10.0.0.1 -> 10.0.0.2 "
                "UDP: 1234 -> 1234 incrementing 100 } }"
                % (worker, worker, self.pg0.remote_mac, self.pg1.remote_mac)
            )
        policed = 0
        self.vapi.cli("packet-generator enable-stream")
        for i in range(100):
            policer = self.add_policer(cir=1000000, burst=1000000)
            if i % 2:
                policer.bind_vpp_config(i // 2 % 2, True)
            policer.apply_vpp_config(self.sw_if_index(dir), dir, True)
            self.sleep(0.002)
            policer.update()
            self.sleep(0.002)
            stats = policer.get_stats()
            policed += stats["conform_packets"] + stats["violate_packets"]
            policer.apply_vpp_config(self.sw_if_index(dir), dir, False)
            policer.remove_vpp_config()
        self.vapi.cli("packet-generator disable-stream")
        for worker in (0, 1):
            self.vapi.cli("packet-generator delete detach-%d" % worker)
        self.assertGreater(policed, 0)

        # The neighbours are not affected
        self.assertNotIn("policer", self.send(0))

    def test_l2_detach_input(self):
        """L2 input policer updated and deleted during handoff"""
        self.l2_detach_test(Dir.RX)

    def test_l2_detach_output(self):
        """L2 output policer updated and deleted during handoff"""
        self.l2_detach_test(Dir.TX)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
