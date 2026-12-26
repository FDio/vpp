#!/usr/bin/env python3

import unittest

from asfframework import VppAsfTestCase, VppTestRunner
from vpp_ip_route import VppIpTable, VppIpRoute, VppRoutePath
from config import config


@unittest.skipIf(
    "vperf" in config.excluded_plugins, "Exclude tests requiring vperf plugin"
)
class TestTCP(VppAsfTestCase):
    """TCP Test Case"""

    # The vperf client CLI returns after the whole transfer, which can take more
    # than five seconds on CI runners.
    vapi_response_timeout = 15

    @classmethod
    def setUpClass(cls):
        super(TestTCP, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestTCP, cls).tearDownClass()

    def setUp(self):
        super(TestTCP, self).setUp()
        self.vapi.session_enable_disable(is_enable=1)
        self.create_loopback_interfaces(2)

        table_id = 0

        for i in self.lo_interfaces:
            i.admin_up()

            if table_id != 0:
                tbl = VppIpTable(self, table_id)
                tbl.add_vpp_config()

            i.set_table_ip4(table_id)
            i.config_ip4()
            table_id += 1

        # Configure namespaces
        self.vapi.app_namespace_add_del_v4(
            namespace_id="0", sw_if_index=self.loop0.sw_if_index
        )
        self.vapi.app_namespace_add_del_v4(
            namespace_id="1", sw_if_index=self.loop1.sw_if_index
        )

    def tearDown(self):
        self.vapi.app_namespace_add_del_v4(
            is_add=0, namespace_id="0", sw_if_index=self.loop0.sw_if_index
        )
        self.vapi.app_namespace_add_del_v4(
            is_add=0, namespace_id="1", sw_if_index=self.loop1.sw_if_index
        )
        for i in self.lo_interfaces:
            i.unconfig_ip4()
            i.set_table_ip4(0)
            i.admin_down()
        self.vapi.session_enable_disable(is_enable=0)
        super(TestTCP, self).tearDown()

    def test_tcp_transfer(self):
        """TCP vperf client/server transfer"""

        # Add inter-table routes
        ip_t01 = VppIpRoute(
            self,
            self.loop1.local_ip4,
            32,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=1)],
        )
        ip_t10 = VppIpRoute(
            self,
            self.loop0.local_ip4,
            32,
            [VppRoutePath("0.0.0.0", 0xFFFFFFFF, nh_table_id=0)],
            table_id=1,
        )
        ip_t01.add_vpp_config()
        ip_t10.add_vpp_config()

        # Start builtin server and client
        uri = "tcp://" + self.loop0.local_ip4 + "/1234"
        error = self.vapi.cli("vperf server appns 0 fifo-size 4k uri " + uri)
        if error:
            self.logger.critical(error)
            self.assertNotIn("failed", error)

        error = self.vapi.cli(
            "vperf client bytes 10m appns 1 "
            + "fifo-size 4k test-bytes "
            + "syn-timeout 10 uri "
            + uri
        )
        if error:
            self.logger.critical(error)
            self.assertNotIn("failed", error)

        # Delete inter-table routes
        ip_t01.remove_vpp_config()
        ip_t10.remove_vpp_config()


class TestTCPUnitTests(VppAsfTestCase):
    "TCP Unit Tests"

    # Timer-driven CLI subtests can take more than five seconds on CI runners.
    vapi_response_timeout = 15

    @classmethod
    def setUpClass(cls):
        super(TestTCPUnitTests, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestTCPUnitTests, cls).tearDownClass()

    def setUp(self):
        super(TestTCPUnitTests, self).setUp()
        self.vapi.session_enable_disable(is_enable=1)

    def tearDown(self):
        super(TestTCPUnitTests, self).tearDown()
        self.vapi.session_enable_disable(is_enable=0)

    def test_tcp_unittest(self):
        """TCP Unit Tests"""
        # Tamper cases intentionally wait for RTOs. Run them separately so no
        # individual API request consumes the shared CLI response timeout.
        test_cases = (
            "sack",
            "dsack-undo",
            "dsack-rx",
            "lookup",
            "delivery",
            "persist",
            "limited-transmit",
            "rto",
            "rst",
            "fin-rst",
            "syn-data",
            "timewait",
            "half-close",
            "close-wait",
            "reset-seq",
            "syn-rxt",
            "synack-rtt",
            "cubic",
            "bbr",
            "bt",
            "rack",
            "startup",
            "ao",
            "gtsm",
            "dscp",
            "tamper fin",
            "tamper lost-ack",
            "tamper peer-fin",
            "tamper chain-rxt",
            "tamper queued-fin",
            "tamper queued-data-loss",
            "tamper queued-data-loss-bt",
            "tamper recov-pt",
            "tamper recov-reentry",
            "tamper entry-credit",
            "tamper dsack-early",
            "tamper strand-head",
            "tamper full-wnd",
            "tamper lost-rxt",
            "tamper lost-rxt-late",
            "tamper lost-rxt-evidence",
            "tamper rescue",
            "tamper prr-safe-ack",
            "tamper recovery-app-data",
            "tamper rto",
            "tamper rto-head",
            "tamper dupack-run",
            "tamper dupack-loss",
            "tamper dsack-rto",
            "tamper dsack-partial",
            "tamper dupack-cwnd",
            "tamper reorder-cwnd",
            "tamper nosack-cwnd",
            "tamper nosack-tail",
            "tamper nosack-partial",
            "tamper nosack-dupacks",
            "tamper ack-cwnd",
            "tamper rcv-wnd-retract",
            "tamper snd-small-wnd",
            "tamper rcv-wnd-update",
            "tamper limited-tx",
            "tamper old-ack-tx",
        )

        for test_case in test_cases:
            with self.subTest(test_case=test_case):
                error = self.vapi.cli(f"test tcp {test_case}")
                if error:
                    self.logger.critical(error)
                self.assertNotIn("failed", error)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
