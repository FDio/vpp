#!/usr/bin/env python3

import os
import socket
import struct
import unittest

from asfframework import VppAsfTestCase, VppTestRunner

from vpp_vhost_interface import VppVhostInterface
from config import config
from vpp_papi import VppEnum
from vpp_papi_exceptions import UnexpectedApiReturnValueError


@unittest.skipIf("vhost" in config.excluded_plugins, "Exclude Vhost plugin tests")
class TesVhostInterface(VppAsfTestCase):
    """Vhost User Test Case"""

    @classmethod
    def setUpClass(cls):
        super(TesVhostInterface, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TesVhostInterface, cls).tearDownClass()

    def tearDown(self):
        super(TesVhostInterface, self).tearDown()
        if not self.vpp_dead:
            if_dump = self.vapi.sw_interface_vhost_user_dump()
            for ifc in if_dump:
                self.vapi.delete_vhost_user_if(ifc.sw_if_index)

    def test_vhost(self):
        """Vhost User add/delete interface test"""
        self.logger.info("Vhost User add interfaces")

        # create interface 1 (vhost-user0)
        vhost_if1 = VppVhostInterface(self, sock_filename="/tmp/sock1")
        vhost_if1.add_vpp_config()
        vhost_if1.admin_up()

        # create interface 2 (vhost-user1)
        vhost_if2 = VppVhostInterface(self, sock_filename="/tmp/sock2")
        vhost_if2.add_vpp_config()
        vhost_if2.admin_up()

        # verify both interfaces in the show
        ifs = self.vapi.cli("show interface")
        self.assertIn("vhost-user0", ifs)
        self.assertIn("vhost-user1", ifs)

        # verify they are in the dump also
        if_dump = self.vapi.sw_interface_vhost_user_dump()
        self.assertTrue(vhost_if1.is_interface_config_in_dump(if_dump))
        self.assertTrue(vhost_if2.is_interface_config_in_dump(if_dump))

        # delete vhost-user1
        self.logger.info("Deleting vhost-user1")
        vhost_if2.remove_vpp_config()

        self.logger.info("Verifying vhost-user1 is deleted")

        ifs = self.vapi.cli("show interface")
        # verify vhost-user0 still in the show
        self.assertIn("vhost-user0", ifs)

        # verify vhost-user1 not in the show
        self.assertNotIn("vhost-user1", ifs)

        # verify vhost-user1 is not in the dump
        if_dump = self.vapi.sw_interface_vhost_user_dump()
        self.assertFalse(vhost_if2.is_interface_config_in_dump(if_dump))

        # verify vhost-user0 is still in the dump
        self.assertTrue(vhost_if1.is_interface_config_in_dump(if_dump))

        # delete vhost-user0
        self.logger.info("Deleting vhost-user0")
        vhost_if1.remove_vpp_config()

        self.logger.info("Verifying vhost-user0 is deleted")

        # verify vhost-user0 not in the show
        ifs = self.vapi.cli("show interface")
        self.assertNotIn("vhost-user0", ifs)

        # verify vhost-user0 is not in the dump
        if_dump = self.vapi.sw_interface_vhost_user_dump()
        self.assertFalse(vhost_if1.is_interface_config_in_dump(if_dump))

    def test_vhost_interface_state(self):
        """Vhost User interface states and events test"""

        self.vapi.want_interface_events()

        # clear outstanding events
        # (like delete interface events from other tests)
        self.vapi.collect_events()

        vhost_if = VppVhostInterface(self, sock_filename="/tmp/sock1")

        # create vhost interface
        vhost_if.add_vpp_config()
        self.sleep(0.1)
        events = self.vapi.collect_events()
        # creating interface does now create events
        self.assert_equal(len(events), 1, "number of events")

        vhost_if.admin_up()
        vhost_if.assert_interface_state(1, 0, expect_event=True)

        vhost_if.admin_down()
        vhost_if.assert_interface_state(0, 0, expect_event=True)

        # delete vhost interface
        vhost_if.remove_vpp_config()
        event = self.vapi.wait_for_event(timeout=1)
        self.assert_equal(event.sw_if_index, vhost_if.sw_if_index, "sw_if_index")
        self.assert_equal(event.deleted, 1, "deleted flag")

        # verify there are no more events
        events = self.vapi.collect_events()
        self.assert_equal(len(events), 0, "number of events")

    def test_vhost_interface_custom_mac_addr(self):
        """Vhost User interface custom mac address test"""

        mac_addr = "aa:bb:cc:dd:ee:ff"
        vhost_if = VppVhostInterface(
            self, sock_filename="/tmp/sock1", use_custom_mac=1, mac_address=mac_addr
        )

        # create vhost interface
        vhost_if.add_vpp_config()
        self.sleep(0.1)

        # verify mac in the dump
        if_dump_list = self.vapi.sw_interface_dump(sw_if_index=vhost_if.sw_if_index)
        self.assert_equal(len(if_dump_list), 1, "if dump length")

        [if_dump] = if_dump_list
        self.assert_equal(if_dump.l2_address.mac_string, mac_addr, "MAC Address")

        # delete vhost-user
        self.logger.info("Deleting vhost-user")
        vhost_if.remove_vpp_config()

    def test_vhost_tx_placement(self):
        """Vhost User tx placement configuration test"""

        e = VppEnum.vl_api_vhost_user_tx_placement_t
        modes = {
            "default": e.VHOST_USER_API_TX_PLACEMENT_DEFAULT,
            "distributed": e.VHOST_USER_API_TX_PLACEMENT_DISTRIBUTED,
            "full": e.VHOST_USER_API_TX_PLACEMENT_FULL,
        }
        flags = {
            "default": "",
            "distributed": "distribute-tx-placement",
            "full": "full-tx-placement",
        }

        def configured(name):
            out = self.vapi.cli(f"show vhost-user {name}")
            found = [m for m in modes if f"  TX placement {m}" in out]
            return found[0] if found else "default"

        # create with the API and with the CLI
        for mode, value in modes.items():
            vhost_if = VppVhostInterface(
                self, sock_filename="/tmp/sock1", tx_placement=value
            )
            vhost_if.add_vpp_config()
            self.assertEqual(configured(vhost_if.name), mode)
            vhost_if.remove_vpp_config()

            name = self.vapi.cli(
                f"create vhost-user socket /tmp/sock1 {flags[mode]}"
            ).strip()
            self.assertEqual(configured(name), mode)
            self.vapi.cli(f"delete vhost-user {name}")

        # one of them only
        r = self.vapi.cli_return_response(
            "create vhost-user socket /tmp/sock1 "
            "distribute-tx-placement full-tx-placement"
        )
        self.assertNotEqual(r.retval, 0)

        # it is the default placement if it is not given
        vhost_if = VppVhostInterface(self, sock_filename="/tmp/sock1")
        vhost_if.add_vpp_config()
        self.assertEqual(configured(vhost_if.name), "default")

        # change it with the API and with the CLI
        idx = vhost_if.sw_if_index
        balance = f"set interface tx-queue {vhost_if.name} balance"
        for mode in ("distributed", "full", "default", "full", "distributed"):
            self.vapi.vhost_user_rebalance_tx_queues(
                sw_if_index=idx, tx_placement=modes[mode]
            )
            self.assertEqual(configured(vhost_if.name), mode)
        for mode in ("default", "full", "distributed"):
            self.vapi.cli(f"{balance} {mode}")
            self.assertEqual(configured(vhost_if.name), mode)

        # modifying the interface keeps the setting
        self.vapi.modify_vhost_user_if_v2(sw_if_index=idx, sock_filename="/tmp/sock2")
        self.assertEqual(configured(vhost_if.name), "distributed")

        # balance does not go with queue or threads
        for args in ("distributed queue 0", "full threads 0", "even", ""):
            r = self.vapi.cli_return_response(f"{balance} {args}")
            self.assertNotEqual(r.retval, 0, args)
        self.assertEqual(configured(vhost_if.name), "distributed")
        vhost_if.remove_vpp_config()

        # other interface types are refused
        loop = self.vapi.create_loopback()
        with self.vapi.assert_negative_api_retval():
            self.vapi.vhost_user_rebalance_tx_queues(
                sw_if_index=loop.sw_if_index, tx_placement=modes["full"]
            )
        r = self.vapi.cli_return_response("set interface tx-queue loop0 balance full")
        self.assertNotEqual(r.retval, 0)
        self.vapi.delete_loopback(sw_if_index=loop.sw_if_index)


class VhostUserFrontend:
    """The hypervisor side of a vhost-user socket, to start and stop queues"""

    GET_VRING_BASE = 11
    SET_VRING_KICK = 12
    SET_VRING_ENABLE = 18
    VERSION = 1
    NO_FD = 0x100

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(path)

    def _send(self, request, payload):
        hdr = struct.pack("=III", request, self.VERSION, len(payload))
        self.sock.sendall(hdr + payload)

    def start(self, queue):
        self._send(self.SET_VRING_KICK, struct.pack("=Q", (2 * queue) | self.NO_FD))

    def enable(self, queue, on=True):
        self._send(self.SET_VRING_ENABLE, struct.pack("=II", 2 * queue, int(on)))

    def stop(self, queue):
        self._send(self.GET_VRING_BASE, struct.pack("=II", 2 * queue, 0))
        self.sock.recv(20, socket.MSG_WAITALL)

    def close(self):
        self.sock.close()


@unittest.skipIf("vhost" in config.excluded_plugins, "Exclude Vhost plugin tests")
class TestVhostTxPlacement(VppAsfTestCase):
    """Vhost User tx placement Test Case"""

    vpp_worker_count = 3

    # values of vhost_user_tx_placement
    DEFAULT, DISTRIBUTED, FULL = range(3)

    # threads of each queue, thread 0 is the main thread
    ONE_QUEUE = {0: [0, 1, 2, 3]}
    TWO_QUEUES = {
        DEFAULT: {0: [0, 2], 1: [1, 3]},
        DISTRIBUTED: {0: [0, 2, 3], 1: [1, 3]},
        FULL: {0: [0, 1, 2, 3], 1: [1, 2, 3]},
    }

    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.tempdir, "vhost.sock")
        self.frontend = None
        self.vhost_if = None

    def tearDown(self):
        if self.frontend:
            self.frontend.close()
        super().tearDown()
        if self.vhost_if and not self.vpp_dead:
            self.vhost_if.remove_vpp_config()

    def create(self, mode):
        self.vhost_if = VppVhostInterface(
            self, sock_filename=self.path, is_server=1, tx_placement=mode
        )
        self.vhost_if.add_vpp_config()
        self.vhost_if.admin_up()

    def connect(self):
        if self.frontend:
            self.frontend.close()
            self.sleep(0.2)
        self.frontend = VhostUserFrontend(self.path)

    def start_two_queues(self):
        for queue in range(2):
            self.frontend.start(queue)
            self.frontend.enable(queue)

    def placement(self):
        try:
            _, details = self.vapi.sw_interface_tx_placement_get(
                sw_if_index=self.vhost_if.sw_if_index
            )
        except UnexpectedApiReturnValueError:
            # the guest has not started a queue yet
            return {}
        return {d.queue_id: sorted(d.threads) for d in details if d.array_size}

    def assert_placement(self, expected):
        for _ in range(20):
            if self.placement() == expected:
                break
            self.sleep(0.1)
        self.assertEqual(self.placement(), expected)

    def rebalance(self, mode):
        self.vapi.vhost_user_rebalance_tx_queues(
            sw_if_index=self.vhost_if.sw_if_index, tx_placement=mode
        )

    def check_negotiation(self, mode):
        two_queues = self.TWO_QUEUES[mode]
        self.create(mode)
        self.connect()
        self.frontend.start(0)
        self.frontend.enable(0)
        self.assert_placement(self.ONE_QUEUE)
        self.frontend.start(1)
        self.frontend.enable(1)
        self.assert_placement(two_queues)

        # a disabled queue has no threads
        self.frontend.enable(1, False)
        self.assert_placement(self.ONE_QUEUE)
        self.frontend.enable(1)
        self.assert_placement(two_queues)

        # neither has a stopped one
        self.frontend.stop(1)
        self.assert_placement(self.ONE_QUEUE)

        # reconnect
        self.connect()
        self.start_two_queues()
        self.assert_placement(two_queues)

        # interface down and up
        self.vhost_if.admin_down()
        self.vhost_if.admin_up()
        self.assert_placement(two_queues)

    def test_default(self):
        """Vhost User default tx placement when the queues change"""
        self.check_negotiation(self.DEFAULT)

    def test_distributed(self):
        """Vhost User distributed tx placement when the queues change"""
        self.check_negotiation(self.DISTRIBUTED)

    def test_full(self):
        """Vhost User full tx placement when the queues change"""
        self.check_negotiation(self.FULL)

    def test_rebalance(self):
        """Vhost User rebalance the tx queues of an active interface"""
        self.create(self.DEFAULT)
        self.connect()
        self.start_two_queues()
        self.assert_placement(self.TWO_QUEUES[self.DEFAULT])

        for mode in (
            self.DISTRIBUTED,
            self.FULL,
            self.DEFAULT,
            self.FULL,
            self.DISTRIBUTED,
        ):
            self.rebalance(mode)
            self.assertEqual(self.placement(), self.TWO_QUEUES[mode])

        # the new choice is kept
        for mode, name in ((self.FULL, "full"), (self.DEFAULT, "default")):
            self.vapi.cli(f"set interface tx-queue {self.vhost_if.name} balance {name}")
            self.assertEqual(self.placement(), self.TWO_QUEUES[mode])
            self.connect()
            self.start_two_queues()
            self.assert_placement(self.TWO_QUEUES[mode])


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
