#!/usr/bin/env python3

import os
import unittest

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from framework import VppTestCase
from asfframework import VppTestRunner
from config import config


@unittest.skipIf(
    "dispatch-trace" in config.excluded_plugins, "Exclude dispatch trace plugin tests"
)
class TestPcap(VppTestCase):
    """Pcap Unit Test Cases"""

    @classmethod
    def setUpClass(cls):
        super(TestPcap, cls).setUpClass()

        cls.create_pg_interfaces(range(1))
        for i in cls.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.admin_down()

        super(TestPcap, cls).tearDownClass()

    def setUp(self):
        super(TestPcap, self).setUp()

    def tearDown(self):
        super(TestPcap, self).tearDown()

    # This is a code coverage test, but it only runs for 0.3 seconds
    # might as well just run it...
    def test_pcap_unittest(self):
        """PCAP Capture Tests"""
        cmds = [
            "loop create",
            "set int ip address loop0 11.22.33.1/24",
            "set int state loop0 up",
            "loop create",
            "set int ip address loop1 11.22.34.1/24",
            "set int state loop1 up",
            "set ip neighbor loop1 11.22.34.44 03:00:11:22:34:44",
            "packet-generator new {\n"
            "  name s0\n"
            "  limit 10\n"
            "  size 128-128\n"
            "  interface loop0\n"
            "  tx-interface loop1\n"
            "  node loop1-output\n"
            "  buffer-flags ip4 offload\n"
            "  buffer-offload-flags offload-ip-cksum offload-udp-cksum\n"
            "  data {\n"
            "    IP4: 1.2.3 -> dead.0000.0001\n"
            "    UDP: 11.22.33.44 -> 11.22.34.44\n"
            "      ttl 2 checksum 13\n"
            "    UDP: 1234 -> 2345\n"
            "      checksum 11\n"
            "    incrementing 114\n"
            "  }\n"
            "}",
            "pcap dispatch trace on max 100 buffer-trace pg-input 10",
            "pa en",
            "pcap dispatch trace off",
            "pcap trace rx tx max 1000 intfc any",
            "pcap trace status",
            "pa en",
            "pcap trace status",
            "pcap trace rx tx off",
            "classify filter pcap mask l3 ip4 src match l3 ip4 src 11.22.33.44",
            "pcap trace rx tx max 1000 intfc any file filt.pcap filter",
            "pcap trace status",
            "show cla t verbose 2",
            "show cla t verbose",
            "show cla t",
            "pa en",
            "pcap trace rx tx off",
            "classify filter pcap del mask l3 ip4 src",
        ]

        for cmd in cmds:
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))

        self.assertTrue(os.path.exists("/tmp/dispatch.pcap"))
        self.assertTrue(os.path.exists("/tmp/rxtx.pcap"))
        self.assertTrue(os.path.exists("/tmp/filt.pcap"))
        os.remove("/tmp/dispatch.pcap")
        os.remove("/tmp/rxtx.pcap")
        os.remove("/tmp/filt.pcap")

    def test_pcap_trace_api(self):
        """PCAP API Tests"""

        pkt = (
            Ether(src=self.pg0.local_mac, dst=self.pg0.remote_mac)
            / IP(src=self.pg0.local_ip4, dst=self.pg0.remote_ip4, ttl=2)
            / UDP(sport=1234, dport=2345)
            / Raw(b"\xa5" * 128)
        )

        self.vapi.pcap_trace_on(
            capture_rx=True,
            capture_tx=True,
            max_packets=1000,
            sw_if_index=0,
            filename="trace_any.pcap",
        )
        self.pg_send(self.pg0, pkt * 10)
        self.vapi.pcap_trace_off()

        # Launching trace with filter & no classifier table specified
        # should result in no packet capture
        self.vapi.pcap_trace_on(
            capture_rx=True,
            capture_tx=True,
            max_packets=1000,
            filter=True,
            sw_if_index=0,
            filename="trace_any_invalid_filter.pcap",
        )
        self.pg_send(self.pg0, pkt * 10)
        with self.vapi.assert_negative_api_retval():
            self.vapi.pcap_trace_off()
        self.assertFalse(os.path.exists("/tmp/trace_any_invalid_filter.pcap"))

        self.vapi.cli(
            f"classify filter pcap mask l3 ip4 src match l3 ip4 src {self.pg0.local_ip4}"
        )
        self.vapi.pcap_trace_on(
            capture_rx=True,
            capture_tx=True,
            filter=True,
            max_packets=1000,
            sw_if_index=0,
            filename="trace_any_filter.pcap",
        )
        self.pg_send(self.pg0, pkt * 10)
        self.vapi.pcap_trace_off()
        self.vapi.cli("classify filter pcap del mask l3 ip4 src")

        pkt = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            # wrong destination address
            / IP(src=self.pg0.local_ip4, dst=self.pg0.local_ip4, ttl=2)
            / UDP(sport=1234, dport=2345)
            / Raw(b"\xa5" * 128)
        )

        self.vapi.pcap_trace_on(
            capture_drop=True,
            max_packets=1000,
            sw_if_index=0,
            error="{ip4-local}.{spoofed_local_packets}",
            filename="trace_drop_err.pcap",
        )
        self.pg_send(self.pg0, pkt * 10)
        self.vapi.pcap_trace_off()

        self.assertTrue(os.path.exists("/tmp/trace_any.pcap"))
        self.assertTrue(os.path.exists("/tmp/trace_any_filter.pcap"))
        self.assertTrue(os.path.exists("/tmp/trace_drop_err.pcap"))
        os.remove("/tmp/trace_any.pcap")
        os.remove("/tmp/trace_any_filter.pcap")
        os.remove("/tmp/trace_drop_err.pcap")

        # Attempting to start a trace with no filename should return an error
        with self.vapi.assert_negative_api_retval():
            self.vapi.pcap_trace_on(
                capture_rx=True,
                capture_tx=True,
                filter=True,
                max_packets=1000,
                sw_if_index=0,
            )

        # Attempting to start a trace with an invalid sw_if_index should return an error
        with self.vapi.assert_negative_api_retval():
            self.vapi.pcap_trace_on(
                capture_rx=True,
                capture_tx=True,
                filter=True,
                max_packets=1000,
                sw_if_index=0xFFFFFF,
            )

    def test_pcap_large_preallocate(self):
        """The original 100000-packet reservation must work with enough heap."""
        import shutil
        import time
        from scapy.utils import rdpcap

        pid = self.vpp.pid
        filename = f"capture-large-{pid}.pcap"
        output = os.path.join("/tmp", filename)
        packet = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
            / UDP(sport=1234, dport=2345)
            / Raw(b"large-capture-regression" * 4)
        )

        # A small successful reservation would miss the original large size.
        # Reserve the same 151600000 bytes on the normal, larger VPP heap.
        started = time.monotonic()
        self.vapi.pcap_trace_on(
            capture_rx=True,
            preallocate_data=True,
            free_data=True,
            max_packets=100000,
            max_bytes_per_packet=1500,
            sw_if_index=self.pg0.sw_if_index,
            filename=filename,
        )
        allocation_ms = (time.monotonic() - started) * 1000
        self.pg_send(self.pg0, packet * 64)
        self.vapi.pcap_trace_off()

        # Reading the actual file proves that a large reserve still produces
        # ordinary records and can be stopped before reaching its count limit.
        captured = rdpcap(output)
        self.assertEqual(len(captured), 64)
        self.assertTrue(all(bytes(p) == bytes(packet) for p in captured))
        shutil.copyfile(output, os.path.join(self.tempdir, filename))
        os.remove(output)
        self.assertIsNone(self.vpp.poll())
        self.assertEqual(self.vpp.pid, pid)
        self.logger.info(
            "Large capture PID=%s reserved_bytes=151600000 captured=64 "
            "allocation_ms=%.3f",
            pid,
            allocation_ms,
        )


class TestPcapMemory(VppTestCase):
    """Capture allocation failure must not stop forwarding."""

    # Give startup room; make the capture request exceed the whole heap.
    MAIN_HEAP_BYTES = 256 << 20
    OOM_PACKET_COUNT = 200000
    OOM_PACKET_BYTES = 1500
    PCAP_RECORD_HEADER_BYTES = 16
    OOM_RESERVATION_BYTES = OOM_PACKET_COUNT * (
        OOM_PACKET_BYTES + PCAP_RECORD_HEADER_BYTES
    )
    extra_vpp_heap_config = str(MAIN_HEAP_BYTES)
    extra_vpp_plugin_config = ["plugin default { disable }"]

    def _assert_oversized_capture_request(self):
        # Keep filtered runs independent and reject invalid test parameters.
        # A changed budget could stop exercising allocation failure.
        self.assertGreater(self.OOM_PACKET_COUNT, 0, "Capture count must be positive")
        self.assertLessEqual(
            self.OOM_PACKET_COUNT, 0xFFFFFFFF, "Capture count must fit u32"
        )
        self.assertGreaterEqual(
            self.OOM_PACKET_BYTES, 32, "Capture bytes must reach the API minimum"
        )
        self.assertLessEqual(
            self.OOM_PACKET_BYTES, 9000, "Capture bytes must meet the API maximum"
        )
        self.assertGreater(
            self.OOM_PACKET_COUNT * self.OOM_PACKET_BYTES,
            self.MAIN_HEAP_BYTES,
            "Payload alone must exceed the entire VPP main heap",
        )
        self.assertLessEqual(
            self.OOM_RESERVATION_BYTES,
            0xFFFFFFFF,
            "Capture budget must fit u32 to reach the allocator",
        )
        self.logger.info(
            "OOM request heap_bytes=%s packet_count=%s max_bytes_per_packet=%s "
            "reservation_bytes=%s",
            self.MAIN_HEAP_BYTES,
            self.OOM_PACKET_COUNT,
            self.OOM_PACKET_BYTES,
            self.OOM_RESERVATION_BYTES,
        )

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_pg_interfaces(range(2))
        for interface in cls.pg_interfaces:
            interface.admin_up()
            interface.config_ip4()
            interface.resolve_arp()

    @classmethod
    def tearDownClass(cls):
        for interface in cls.pg_interfaces:
            interface.unconfig_ip4()
            interface.admin_down()
        super().tearDownClass()

    def test_capture_resource_failures(self):
        """All capture preparation stages must roll back on allocation failure."""
        # Private heaps reach each small allocation without starving the host.
        # The CLI test also checks ownership and recovery in the same process.
        result = self.vapi.cli("test pcap allocation")
        self.assertIn("all 4 OOM stages and recovery passed", result)

    def test_capture_capacity(self):
        """Concurrent writers must respect count and byte limits."""
        # Contend for the final slot in the real capture append path.
        # The test rejects silent growth and verifies every stored payload.
        result = self.vapi.cli("test pcap capacity")
        self.assertIn("byte/count limits and 4 producers passed", result)

    def test_capture_pressure_forwarding(self):
        """Forward a paced stream while capture requests are rejected."""
        import re
        import time

        self._assert_oversized_capture_request()
        pid = self.vpp.pid
        count = 4000
        packet = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=2345)
            / Raw(b"capture-pressure" * 8)
        )
        worker = 0 if self.get_vpp_worker_count() else None
        self.pg0.add_stream(packet * count, worker=worker)
        name = self.pg0.get_cap_name(worker)
        self.vapi.cli(f"packet-generator configure {name} rate 1000")
        self.pg_enable_capture(self.pg_interfaces)

        def generated():
            status = self.vapi.cli("show packet-generator")
            match = re.search(
                rf"^{re.escape(name[:16])}\s+\w+\s+(\d+)", status, re.MULTILINE
            )
            self.assertIsNotNone(match, status)
            return int(match.group(1))

        # Keep traffic active across the rejection window, rather than only
        # sending packets after the failed request has already returned.
        self.vapi.cli("packet-generator enable")
        time.sleep(0.1)
        before = generated()
        self.assertGreater(before, 0)
        self.assertLess(before, count)
        durations = []
        for attempt in range(10):
            started = time.monotonic()
            with self.vapi.assert_negative_api_retval():
                reply = self.vapi.pcap_trace_on(
                    capture_rx=True,
                    preallocate_data=True,
                    max_packets=self.OOM_PACKET_COUNT,
                    max_bytes_per_packet=self.OOM_PACKET_BYTES,
                    sw_if_index=self.pg0.sw_if_index,
                    filename=f"capture-pressure-{pid}.pcap",
                )
            durations.append(time.monotonic() - started)
            self.assertEqual(reply.retval, -162)
            self.assertIsNone(self.vpp.poll())
            time.sleep(0.01)
        during = generated()
        self.assertGreater(during, before)
        self.assertLess(during, count)

        # An exact receive count detects loss; PCAP timestamps retain pause
        # evidence without claiming that API worker barriers are pause-free.
        received = self.pg1.get_capture(count)
        # Match pg_start cleanup so the next test cannot replay this stream.
        self.vapi.cli(f"packet-generator delete {name}")
        type(self)._old_pcaps.extend(type(self)._pcaps)
        type(self)._pcaps = []
        self.assertEqual(len(received), count)
        self.assertEqual(self.vpp.pid, pid)
        timestamps = sorted(float(p.time) for p in received)
        max_gap = max(b - a for a, b in zip(timestamps, timestamps[1:]))
        self.logger.info(
            "Pressure PID=%s generated_before=%s generated_during=%s "
            "sent=%s received=%s lost=0 request_max_ms=%.3f max_gap_ms=%.3f",
            pid,
            before,
            during,
            count,
            len(received),
            max(durations) * 1000,
            max_gap * 1000,
        )

    def test_capture_allocation_failure(self):
        """Reject an oversized allocation and keep the same VPP alive."""
        import shutil
        from scapy.utils import rdpcap

        self._assert_oversized_capture_request()
        pid = self.vpp.pid
        packet = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=2345)
            / Raw(b"capture-oom-regression" * 4)
        )
        filename = f"capture-oom-{pid}.pcap"
        output = os.path.join("/tmp", filename)

        # First prove the test route works, so an OOM cannot hide traffic loss.
        self.send_and_expect(self.pg0, packet * 32, self.pg1)

        # This request exceeds the heap even before PCAP record headers.
        # Repeated rejections must leave the process and capture state usable.
        for attempt in range(5):
            with self.vapi.assert_negative_api_retval():
                reply = self.vapi.pcap_trace_on(
                    capture_rx=True,
                    preallocate_data=True,
                    max_packets=self.OOM_PACKET_COUNT,
                    max_bytes_per_packet=self.OOM_PACKET_BYTES,
                    sw_if_index=self.pg0.sw_if_index,
                    filename=filename,
                )
            self.assertEqual(reply.retval, -162)
            self.assertIsNone(self.vpp.poll())
            self.assertEqual(self.vpp.pid, pid)
            self.assertIn("disabled", self.vapi.cli("pcap trace status"))
            self.send_and_expect(self.pg0, packet * 32, self.pg1)
            self.logger.info("OOM retry=%s PID=%s forwarded=32", attempt, pid)

        # A representational overflow is an invalid request, not allocator OOM.
        # Reject it before the byte-vector length could wrap around.
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.pcap_trace_on(
                capture_rx=True,
                preallocate_data=True,
                max_packets=0xFFFFFFFF,
                max_bytes_per_packet=9000,
                sw_if_index=self.pg0.sw_if_index,
                filename=filename,
            )
        self.assertEqual(reply.retval, -70)
        self.assertIsNone(self.vpp.poll())

        # A failed large request must not poison later captures or restarts.
        # Exercise eager and lazy allocation while packets keep being routed.
        for preallocate in (True, False, True):
            self.vapi.pcap_trace_on(
                capture_rx=True,
                preallocate_data=preallocate,
                free_data=True,
                max_packets=17,
                max_bytes_per_packet=1500,
                sw_if_index=self.pg0.sw_if_index,
                filename=filename,
            )
            self.send_and_expect(self.pg0, packet * 64, self.pg1)
            self.vapi.pcap_trace_off()
            captured = rdpcap(output)
            self.assertEqual(len(captured), 17)
            self.assertTrue(all(bytes(p) == bytes(packet) for p in captured))
            shutil.copyfile(
                output,
                os.path.join(self.tempdir, f"capture-{preallocate}-{pid}.pcap"),
            )
            os.remove(output)
            self.assertIsNone(self.vpp.poll())
            self.assertEqual(self.vpp.pid, pid)
            self.logger.info(
                "Recovered preallocate=%s PID=%s forwarded=64 captured=17",
                preallocate,
                pid,
            )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
