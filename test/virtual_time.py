# SPDX-License-Identifier: Apache-2.0

"""Support for tests that move VPP time instead of waiting for it."""

import math
import re
import time

from scapy.packet import Packet

from vpp_pg_interface import CaptureTimeoutError, VppPGInterface


class VirtualTimeMixin:
    """Mixin for VppTestCase classes whose tests move VPP time

    The VPP clock then stays ahead of the wall clock until the end of the
    class, so capture_time() reads the time of the captured packets from VPP
    and not from the wall clock.
    """

    # Seconds of VPP time to move at each attempt when a test waits for a
    # packet, see wait_for_captured_packet(). None means waiting in real time.
    virtual_time_step: float | None = None
    # wall clock minus VPP clock, measured when the class starts
    vpp_clock_offset: float

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        # keep the sample with the shortest round trip to VPP
        shortest_round_trip = math.inf
        for _ in range(5):
            before = time.time()
            vpp_time = cls.vpp_clock()
            after = time.time()
            if after - before < shortest_round_trip:
                shortest_round_trip = after - before
                cls.vpp_clock_offset = (before + after) / 2 - vpp_time

    @classmethod
    def vpp_clock(cls) -> float:
        """VPP time, including the offset added by virtual time"""
        out = cls.vapi.cli("show clock")
        now = float(re.search(r"Time now ([0-9.]+)", out).group(1))
        offset = float(re.search(r"Thread 0 offset ([-0-9.]+)", out).group(1))
        return now + offset

    def capture_time(self) -> float:
        """Current time, as found in the timestamps of captured packets"""
        return self.vpp_clock_offset + self.vpp_clock()

    def wait_for_captured_packet(
        self, interface: VppPGInterface, timeout: float
    ) -> Packet:
        """Return the next packet captured on an interface

        With a virtual_time_step, the test does not wait for the packet in
        real time: it moves VPP time by that step until the packet shows up,
        or until timeout seconds of VPP time have passed.
        """
        step = self.virtual_time_step
        if step is None:
            return super().wait_for_captured_packet(interface, timeout)
        waited = 0.0
        while True:
            try:
                return interface.wait_for_packet(timeout=0.005)
            except CaptureTimeoutError:
                if waited >= timeout:
                    raise
                self.virtual_sleep(step, "next captured packet")
                waited += step
