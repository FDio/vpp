#!/usr/bin/env python3

import unittest
import pexpect
import time
import signal
import threading
from config import config
from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_papi_provider import VppPapiProvider
from scapy.layers.inet import IP, ICMP
from scapy.layers.l2 import Ether
from scapy.packet import Raw


@unittest.skipUnless(config.gcov, "part of code coverage tests")
class TestVlib(VppTestCase):
    """Vlib Unit Test Cases"""

    vpp_worker_count = 1

    @classmethod
    def setUpClass(cls):
        super(TestVlib, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestVlib, cls).tearDownClass()

    def setUp(self):
        super(TestVlib, self).setUp()

    def tearDown(self):
        super(TestVlib, self).tearDown()

    def test_vlib_main_unittest(self):
        """Vlib main.c Code Coverage Test"""

        cmds = [
            "loopback create",
            "packet-generator new {\n"
            " name vlib\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: 00:d0:2d:5e:86:85 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n"
            "}\n",
            "event-logger trace dispatch",
            "event-logger stop",
            "event-logger clear",
            "event-logger resize 102400",
            "event-logger restart",
            "pcap dispatch trace on max 100 buffer-trace pg-input 15",
            "pa en",
            "show event-log 100 all",
            "event-log save",
            "event-log save foo",
            "pcap dispatch trace",
            "pcap dispatch trace status",
            "pcap dispatch trace off",
            "show vlib frame-allocation",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))

    def test_vlib_node_cli_unittest(self):
        """Vlib node_cli.c Code Coverage Test"""

        cmds = [
            "loopback create",
            "packet-generator new {\n"
            " name vlib\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: 00:d0:2d:5e:86:85 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n"
            "}\n",
            "show vlib graph",
            "show vlib graph ethernet-input",
            "show vlib graphviz",
            "show vlib graphviz graphviz.dot",
            "pa en",
            "show runtime ethernet-input",
            "show runtime brief verbose max summary",
            "clear runtime",
            "show node index 1",
            "show node ethernet-input",
            "show node pg-input",
            "set node function",
            "set node function no-such-node",
            "set node function cdp-input default",
            "set node function ethernet-input default",
            "set node function ethernet-input bozo",
            "set node function ethernet-input",
            "show \t",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))

    def test_vlib_buffer_c_unittest(self):
        """Vlib buffer.c Code Coverage Test"""

        cmds = [
            "loopback create",
            "packet-generator new {\n"
            " name vlib\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: 00:d0:2d:5e:86:85 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n"
            "}\n",
            "event-logger trace",
            "event-logger trace enable",
            "event-logger trace api cli barrier",
            "pa en",
            "show interface bogus",
            "event-logger trace disable api cli barrier",
            "event-logger trace circuit-node ethernet-input",
            "event-logger trace circuit-node ethernet-input disable",
            "clear interfaces",
            "test vlib",
            "test vlib2",
            "show memory api-segment stats-segment main-heap verbose",
            "leak-check { show memory }",
            "show cpu",
            "memory-trace main-heap",
            "memory-trace main-heap api-segment stats-segment",
            "leak-check { show version }",
            "show version ?",
            "comment { show version }",
            "uncomment { show version }",
            "show memory main-heap",
            "show memory bogus",
            "choices",
            "test heap-validate",
            "memory-trace main-heap disable",
            "show buffers",
            "show eve",
            "show help",
            "show ip ",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))

    def test_vlib_format_unittest(self):
        """Vlib format.c Code Coverage Test"""

        cmds = [
            "loopback create",
            "classify filter pcap mask l2 proto match l2 proto 0x86dd",
            "classify filter pcap del",
            "test format-vlib",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))

    def test_vlib_main_unittest(self):
        """Reap a dead client of a private binary API segment"""

        vat_path = config.vpp + "_api_test"
        vat = pexpect.spawn(vat_path, ["socket-name", self.get_api_sock_path()])
        self.addCleanup(vat.close, force=True)
        vat.expect_exact("vat# ", timeout=10)
        vat.sendline("sock_init_shm")
        vat.expect_exact("vat# ", timeout=10)
        registration = ["vpp_api_test[shm]", str(vat.pid)]

        def has_registration():
            output = self.vapi.cli("show api clients")
            return any(line.split()[:2] == registration for line in output.splitlines())

        self.assertTrue(
            has_registration(), "VAT did not register a shared-memory client"
        )
        vat.kill(signal.SIGKILL)
        vat.wait()

        deadline = time.monotonic() + 70
        while has_registration():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.fail(f"Shared-memory client {vat.pid} was not reaped")
            time.sleep(min(0.5, remaining))

    def test_pool(self):
        """Fixed-size Pool Test"""

        cmds = [
            "test pool",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))


class TestVlibTimingWheel(VppTestCase):
    """VLIB timing-wheel unit test"""

    def test_vlib_timer_wheel(self):
        r = self.vapi.cli_return_response("test vlib timing-wheel")
        self.assertEqual(r.retval, 0, getattr(r, "reply", ""))


class TemplatePoolCacheWorkers(VppTestCase):
    """VLIB Multi Workers Pool Test Cases"""

    def test_multi_workers_pool(self):
        r = self.vapi.cli_return_response("test pool-cache")
        self.assertEqual(r.retval, 0, getattr(r, "reply", ""))


class TestPoolCacheMainThread(TemplatePoolCacheWorkers):
    """VLIB Main thread Pool Cache Test Cases"""

    vpp_worker_count = 0

    def test_pool_cache_perf_detects_main_thread_errors(self):
        r = self.vapi.cli_return_response(
            "test pool-cache-perf mode local rounds 1 batch-size 1 "
            "warmup-rounds 0 samples 1"
        )
        self.assertNotEqual(r.retval, 0)
        self.assertIn("pool-cache perf saw 1 main-thread errors", r.reply)


class TestPoolCache2Workers(TemplatePoolCacheWorkers):
    """VLIB 2 Workers Pool Cache Test Cases"""

    vpp_worker_count = 2


class TestPoolCache4Workers(TemplatePoolCacheWorkers):
    """VLIB 4 Workers Pool Cache Test Cases"""

    vpp_worker_count = 4


class TestPoolCache8Workers(TemplatePoolCacheWorkers):
    """VLIB 8 Workers Pool Cache Test Cases"""

    vpp_worker_count = 8


class TestVlibNodeByName(VppTestCase):
    """Vlib Node By Name Test Cases"""

    vpp_worker_count = 2

    def test_node_by_name_after_new_nodes(self):
        """Node lookup by name on workers after nodes are added"""
        loops = [self.vapi.create_loopback().sw_if_index for i in range(1024)]
        r = self.vapi.cli_return_response("test node-by-name")
        self.assertEqual(r.retval, 0, getattr(r, "reply", ""))
        for sw_if_index in loops:
            self.vapi.delete_loopback(sw_if_index=sw_if_index)


class TestVlibFrameLeak(VppTestCase):
    """Vlib Frame Leak Test Cases"""

    vpp_worker_count = 1

    @classmethod
    def setUpClass(cls):
        super(TestVlibFrameLeak, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestVlibFrameLeak, cls).tearDownClass()

    def setUp(self):
        super(TestVlibFrameLeak, self).setUp()
        # create 1 pg interface
        self.create_pg_interfaces(range(1))

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()

    def tearDown(self):
        super(TestVlibFrameLeak, self).tearDown()
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.admin_down()

    @unittest.skipIf(
        "ping" in config.excluded_plugins, "Exclude tests requiring Ping plugin"
    )
    def test_vlib_mw_refork_frame_leak(self):
        """Vlib worker thread refork leak test case"""
        icmp_id = 0xB
        icmp_seq = 5
        icmp_load = b"\x0a" * 18
        pkt = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
            / ICMP(id=icmp_id, seq=icmp_seq)
            / Raw(load=icmp_load)
        )

        # Send a packet
        self.pg0.add_stream(pkt)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

        rx = self.pg0.get_capture(1)

        self.assertEqual(len(rx), 1)
        rx = rx[0]
        ether = rx[Ether]
        ipv4 = rx[IP]

        self.assertEqual(ether.src, self.pg0.local_mac)
        self.assertEqual(ether.dst, self.pg0.remote_mac)

        self.assertEqual(ipv4.src, self.pg0.local_ip4)
        self.assertEqual(ipv4.dst, self.pg0.remote_ip4)

        # Save allocated frame count
        frame_allocated = {}
        for fs in self.vapi.cli("show vlib frame-allocation").splitlines()[1:]:
            spl = fs.split()
            thread = int(spl[0])
            size = int(spl[1])
            alloc = int(spl[2])
            key = (thread, size)
            frame_allocated[key] = alloc

        # cause reforks
        _ = self.create_loopback_interfaces(1)

        # send the same packet
        self.pg0.add_stream(pkt)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

        rx = self.pg0.get_capture(1)

        self.assertEqual(len(rx), 1)
        rx = rx[0]
        ether = rx[Ether]
        ipv4 = rx[IP]

        self.assertEqual(ether.src, self.pg0.local_mac)
        self.assertEqual(ether.dst, self.pg0.remote_mac)

        self.assertEqual(ipv4.src, self.pg0.local_ip4)
        self.assertEqual(ipv4.dst, self.pg0.remote_ip4)

        # Check that no frame were leaked during refork
        for fs in self.vapi.cli("show vlib frame-allocation").splitlines()[1:]:
            spl = fs.split()
            thread = int(spl[0])
            size = int(spl[1])
            alloc = int(spl[2])
            key = (thread, size)
            self.assertEqual(frame_allocated[key], alloc)


class TestVlibClockAdjust(VppTestCase):
    """Virtual-time adjustment tests"""

    vpp_worker_count = 0

    def test_clock_adjust_concurrent_api_call(self):
        """API message handling while `set clock adjust` is being executed"""
        # 500 s of virtual time take about 0.4 s in a release build, which
        # leaves time for the second message, but more than the default
        # response timeout of 5 s in a debug build
        first = VppPapiProvider("clock-adjust-first", self, 60)
        first.connect()
        second = VppPapiProvider(
            "clock-adjust-second", self, self.vapi_response_timeout
        )
        second.connect()
        reply = {}
        error = {}

        def send_second():
            time.sleep(0.1)
            try:
                reply["reply"] = second.cli("show version")
            except Exception as e:
                error["error"] = e

        sender = threading.Thread(target=send_second)
        sender.start()
        try:
            r = first.cli_return_response("set clock adjust 500")
            self.assertEqual(r.retval, 0, "set clock adjust failed")
        finally:
            sender.join(timeout=self.vapi_response_timeout + 5)
            first.disconnect()
            second.disconnect()

        self.assertFalse(error, f"second API message failed: {error}")
        self.assertIn("reply", reply, "second API reply did not arrive")
        self.assertIn("vpp", reply["reply"].lower())


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
