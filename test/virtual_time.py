# SPDX-License-Identifier: Apache-2.0

"""Support for tests that move VPP time instead of waiting for it."""

import re
import time

from vpp_pg_interface import CaptureTimeoutError


class VirtualTimeMixin:
    """Mixin for VppTestCase classes whose tests move VPP time

    The VPP clock then stays ahead of the wall clock until the end of the
    class, so the timestamps of captured packets are compared with
    vpp_capture_time() and not with time.time().
    """

    # Seconds of VPP time to move at each attempt when the tests wait for a
    # packet, see wait_for_captured_packet(). None means waiting in real time.
    virtual_time_step = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # offset between the wall clock and the VPP clock, taken from the
        # sample with the shortest round trip to VPP
        best = None
        for dummy in range(5):
            before = time.time()
            vpp_time = cls.vpp_clock()
            after = time.time()
            if best is None or after - before < best[0]:
                best = (after - before, (before + after) / 2 - vpp_time)
        cls.vpp_clock_ref = best[1]

    @classmethod
    def vpp_clock(cls):
        """VPP time, including the offset added by virtual time"""
        out = cls.vapi.cli("show clock")
        now = float(re.search(r"Time now ([0-9.]+)", out).group(1))
        offset = float(re.search(r"Thread 0 offset ([-0-9.]+)", out).group(1))
        return now + offset

    def vpp_capture_time(self):
        """Current time, as found in the timestamps of captured packets"""
        return self.vpp_clock_ref + self.vpp_clock()


def capture_clock(test):
    """Return the function that gives the time to compare with the
    timestamps of the packets captured by a test"""
    if isinstance(test, VirtualTimeMixin):
        return test.vpp_capture_time
    return time.time


def wait_for_captured_packet(test, interface, timeout):
    """Return the next packet captured on an interface

    A test with a virtual_time_step does not wait for the packet in real
    time: it moves VPP time by that step until the packet shows up, or until
    timeout seconds of VPP time have passed.
    """
    step = test.virtual_time_step if isinstance(test, VirtualTimeMixin) else None
    if step is None:
        return interface.wait_for_packet(timeout=timeout)
    waited = 0.0
    while True:
        try:
            return interface.wait_for_packet(timeout=0.005)
        except CaptureTimeoutError:
            if waited >= timeout:
                raise
            test.virtual_sleep(step, "next captured packet")
            waited += step
