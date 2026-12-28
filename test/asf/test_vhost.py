#!/usr/bin/env python3

import array
import mmap
import os
import socket
import struct
import time
import unittest

from asfframework import VppAsfTestCase, VppTestRunner

from vpp_vhost_interface import VppVhostInterface
from config import config

VIRTIO_NET_F_MRG_RXBUF = 1 << 15
VIRTIO_RING_F_EVENT_IDX = 1 << 29
VIRTIO_F_VERSION_1 = 1 << 32
VIRTIO_F_RING_PACKED = 1 << 34

VRING_AVAIL_F_NO_INTERRUPT = 1
VRING_USED_F_NO_NOTIFY = 1
VRING_DESC_F_WRITE = 1 << 1
VRING_DESC_F_AVAIL = 1 << 7
VRING_DESC_F_USED = 1 << 15
VRING_EVENT_F_DISABLE = 1
VRING_EVENT_F_DESC = 2


def need_event(event_idx, new_idx, old_idx):
    """vring_need_event () of the virtio specification"""
    return (new_idx - event_idx - 1) & 0xFFFF < (new_idx - old_idx) & 0xFFFF


class Vring:
    """The driver side of a virtqueue, which is not aware of the other side"""

    BUF_SIZE = 2048

    def __init__(self, frontend, index, size, offset):
        self.frontend = frontend
        self.index = index
        self.size = size
        self.is_rx = index % 2 == 0
        self.desc = offset
        self.driver = offset + 0x4000
        self.device = offset + 0x5000
        self.bufs = offset + 0x8000
        self.kickfd = os.eventfd(0, os.EFD_NONBLOCK)
        # not an eventfd, as VPP reads those back
        self.call_reader, self.callfd = os.pipe2(os.O_NONBLOCK)
        self.n_kicks = 0

    def close(self):
        os.close(self.kickfd)
        os.close(self.callfd)
        os.close(self.call_reader)

    # aligned accesses, which the other side can not see half done
    def read16(self, offset):
        return self.frontend.mem16[offset // 2]

    def write16(self, offset, value):
        self.frontend.mem16[offset // 2] = value & 0xFFFF

    def write_buffer_addr(self, desc, slot, length):
        addr = self.frontend.BASE + self.bufs + slot * self.BUF_SIZE
        self.frontend.mem64[desc // 8] = addr
        self.frontend.mem32[desc // 4 + 2] = length

    def calls(self):
        """number of notifications since the last time"""
        try:
            return len(os.read(self.call_reader, 4096)) // 8
        except BlockingIOError:
            return 0

    def kick(self):
        self.n_kicks += 1
        os.eventfd_write(self.kickfd, 1)


class SplitVring(Vring):
    def __init__(self, *args):
        super().__init__(*args)
        self.avail_idx = 0
        for i in range(self.size):
            desc = self.desc + 16 * i
            self.write_buffer_addr(desc, i, self.BUF_SIZE)
            self.write16(desc + 12, VRING_DESC_F_WRITE if self.is_rx else 0)

    @property
    def used_idx(self):
        return self.read16(self.device + 2)

    @property
    def avail_event(self):
        return self.read16(self.device + 4 + 8 * self.size)

    @property
    def used_flags(self):
        return self.read16(self.device)

    def set_avail_flags(self, flags):
        self.write16(self.driver, flags)

    def set_used_event(self, idx):
        """have the device notify us of the used buffer idx"""
        self.write16(self.driver + 4 + 2 * self.size, idx)

    def add(self, n, length=60):
        """make n buffers available, returns whether the device wants a kick"""
        old_idx = self.avail_idx
        for _ in range(n):
            slot = self.avail_idx % self.size
            if not self.is_rx:
                self.frontend.mem32[(self.desc + 16 * slot) // 4 + 2] = 12 + length
            self.write16(self.driver + 4 + 2 * slot, slot)
            self.avail_idx = (self.avail_idx + 1) & 0xFFFF
        self.write16(self.driver + 2, self.avail_idx)
        if self.frontend.features & VIRTIO_RING_F_EVENT_IDX:
            return need_event(self.avail_event, self.avail_idx, old_idx)
        return not self.used_flags & VRING_USED_F_NO_NOTIFY

    def n_used(self, since):
        return (self.used_idx - since) & 0xFFFF


class PackedVring(Vring):
    def __init__(self, *args):
        super().__init__(*args)
        self.next_avail = 0
        self.next_used = 0

    def add(self, n):
        """make n buffers available"""
        for _ in range(n):
            lap, slot = divmod(self.next_avail, self.size)
            desc = self.desc + 16 * slot
            self.write_buffer_addr(desc, slot, self.BUF_SIZE)
            self.write16(desc + 12, slot)
            flags = VRING_DESC_F_WRITE if self.is_rx else 0
            flags |= VRING_DESC_F_USED if lap % 2 else VRING_DESC_F_AVAIL
            self.write16(desc + 14, flags)
            self.next_avail += 1

    def reap(self):
        """take the used buffers back, returns how many there were"""
        n = 0
        while self.next_used < self.next_avail:
            lap, slot = divmod(self.next_used, self.size)
            flags = self.read16(self.desc + 16 * slot + 14)
            wrap = lap % 2 == 0
            if bool(flags & VRING_DESC_F_AVAIL) != wrap:
                break
            if bool(flags & VRING_DESC_F_USED) != wrap:
                break
            self.next_used += 1
            n += 1
        return n

    def set_used_event(self, idx):
        """have the device notify us of the used buffer idx"""
        lap, slot = divmod(idx, self.size)
        self.write16(self.driver, slot | (lap % 2 == 0) << 15)
        self.write16(self.driver + 2, VRING_EVENT_F_DESC)

    def disable_calls(self):
        self.write16(self.driver + 2, VRING_EVENT_F_DISABLE)


class VhostUserFrontend:
    """The guest and its VMM, with one queue pair and without a VM.

    The guest physical and the VMM virtual addresses are the same.
    """

    BASE = 0x100000
    RING_SIZE = 256
    RING_SPACE = 0x100000
    MEM_SIZE = 2 * RING_SPACE

    GET_FEATURES = 1
    SET_FEATURES = 2
    SET_OWNER = 3
    SET_MEM_TABLE = 5
    SET_VRING_NUM = 8
    SET_VRING_ADDR = 9
    SET_VRING_BASE = 10
    SET_VRING_KICK = 12
    SET_VRING_CALL = 13
    VRING_NOFD = 1 << 8

    def __init__(self, sock_filename, features):
        self.features = features | VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MRG_RXBUF
        self.memfd = os.memfd_create("vhost-user-frontend")
        os.ftruncate(self.memfd, self.MEM_SIZE)
        self.mem = mmap.mmap(self.memfd, self.MEM_SIZE)
        self.mem16 = memoryview(self.mem).cast("H")
        self.mem32 = memoryview(self.mem).cast("I")
        self.mem64 = memoryview(self.mem).cast("Q")
        vring = PackedVring if features & VIRTIO_F_RING_PACKED else SplitVring
        self.rx = vring(self, 0, self.RING_SIZE, 0)
        self.tx = vring(self, 1, self.RING_SIZE, self.RING_SPACE)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(sock_filename)

    def close(self):
        self.sock.close()
        self.rx.close()
        self.tx.close()
        for m in self.mem16, self.mem32, self.mem64:
            m.release()
        self.mem.close()
        os.close(self.memfd)

    def send(self, request, payload=b"", fd=None):
        ancillary = []
        if fd is not None:
            fds = array.array("i", [fd])
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)]
        msg = struct.pack("=III", request, 1, len(payload)) + payload
        self.sock.sendmsg([msg], ancillary)

    def get_features(self):
        self.send(self.GET_FEATURES)
        reply = self.sock.recv(12 + 8, socket.MSG_WAITALL)
        return struct.unpack("=IIIQ", reply)[3]

    def sync(self):
        """the reply comes after everything before it is done"""
        self.get_features()

    def set_vring_addr(self, q):
        rings = [self.BASE + x for x in (q.desc, q.device, q.driver)]
        self.send(self.SET_VRING_ADDR, struct.pack("=IIQQQQ", q.index, 0, *rings, 0))

    def set_vring_call(self, q, fd):
        flags = self.VRING_NOFD if fd is None else 0
        self.send(self.SET_VRING_CALL, struct.pack("=Q", q.index | flags), fd)

    def start(self):
        offered = self.get_features()
        assert self.features & ~offered == 0, f"{self.features:x} {offered:x}"
        self.send(self.SET_OWNER)
        self.send(self.SET_FEATURES, struct.pack("=Q", self.features))
        region = (self.BASE, self.MEM_SIZE, self.BASE, 0)
        self.send(self.SET_MEM_TABLE, struct.pack("=IIQQQQ", 1, 0, *region), self.memfd)
        # the position of a packed ring includes the wrap counters
        base = 0x80008000 if self.features & VIRTIO_F_RING_PACKED else 0
        for q in self.rx, self.tx:
            self.send(self.SET_VRING_NUM, struct.pack("=II", q.index, q.size))
            self.send(self.SET_VRING_BASE, struct.pack("=II", q.index, base))
            self.set_vring_addr(q)
            self.send(self.SET_VRING_KICK, struct.pack("=Q", q.index), q.kickfd)
            self.set_vring_call(q, q.callfd)
        self.sync()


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


class VhostUserFrontendTestCase(VppAsfTestCase):
    """Common part of the test cases with a frontend"""

    def connect(self, features):
        sock_filename = f"{self.tempdir}/vhost.sock"
        vhost_if = VppVhostInterface(
            self,
            sock_filename=sock_filename,
            is_server=1,
            enable_packed_ring=bool(features & VIRTIO_F_RING_PACKED),
            enable_event_idx=bool(features & VIRTIO_RING_F_EVENT_IDX),
        )
        vhost_if.add_vpp_config()
        self.addCleanup(vhost_if.remove_vpp_config)
        vhost_if.admin_up()
        self.vhost_if = vhost_if
        self.name = self.vapi.sw_interface_dump(sw_if_index=vhost_if.sw_if_index)[
            0
        ].interface_name

        frontend = VhostUserFrontend(sock_filename, features)
        self.addCleanup(frontend.close)
        frontend.start()
        self.assertIn("up", self.vapi.cli(f"show interface {self.name}"))
        return frontend

    def wait_for(self, what, condition):
        deadline = time.time() + 2
        while not condition():
            self.assertLess(time.time(), deadline, f"timeout: {what}")
            self.sleep(0.001)
        # the dispatch of the node which did it, with its notifications, is over
        self.vapi.cli("show version")

    def send_to_guest(self, n):
        """have VPP send a burst of n packets to the guest"""
        if self.streams:
            self.vapi.cli("packet-generator delete burst")
        self.streams += 1
        self.vapi.cli(
            f"packet-generator new {{ name burst limit {n} size 64-64"
            f" node {self.name}-output tx-interface {self.name}"
            " data { hex 0x02fe0000000102fe0000000288b5 incrementing 50 } }"
        )
        self.vapi.cli("packet-generator enable-stream burst")

    def setUp(self):
        super().setUp()
        self.streams = 0
        self.addCleanup(
            lambda: self.streams and self.vapi.cli("packet-generator delete burst")
        )

    def send_to_split_guest(self, rx, n):
        used_idx = rx.used_idx
        rx.add(n)
        self.send_to_guest(n)
        self.wait_for(f"{n} used buffers", lambda: rx.n_used(used_idx) == n)
        return rx.calls()

    def send_to_packed_guest(self, rx, n):
        used = 0

        def is_done():
            nonlocal used
            used += rx.reap()
            return used == n

        rx.add(n)
        self.send_to_guest(n)
        self.wait_for(f"{n} used buffers", is_done)
        return rx.calls()

    def send_from_guest(self, tx, n):
        """have the guest send a burst of n packets, and kick only if needed"""
        used_idx = tx.used_idx
        need_kick = tx.add(n)
        if need_kick:
            tx.kick()
        self.wait_for(f"{n} packets received", lambda: tx.n_used(used_idx) == n)
        return need_kick


@unittest.skipIf(
    "vhost-user" in config.excluded_plugins, "Exclude vhost-user plugin tests"
)
class TestVhostUserNotifications(VhostUserFrontendTestCase):
    """Vhost User notification suppression Test Case"""

    # every burst is up to the driver, instead of 32 frames or 1 ms
    extra_vpp_config = ["vhost-user", "{", "coalesce-frames", "0", "}"]

    def test_call_flags(self):
        """Vhost User calls without event idx, on a split ring"""
        rx = self.connect(0).rx

        for _ in range(3):
            self.assertEqual(self.send_to_split_guest(rx, 4), 1)
        rx.set_avail_flags(VRING_AVAIL_F_NO_INTERRUPT)
        for _ in range(3):
            self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        rx.set_avail_flags(0)
        self.assertEqual(self.send_to_split_guest(rx, 4), 1)

    def test_call_event_idx(self):
        """Vhost User calls with event idx, on a split ring"""
        rx = self.connect(VIRTIO_RING_F_EVENT_IDX).rx

        # the used index leaves 0, which is where used_event is
        self.assertEqual(self.send_to_split_guest(rx, 4), 1)

        # the driver is polling the ring, it does not move used_event
        calls = [self.send_to_split_guest(rx, 4) for _ in range(20)]
        self.assertEqual(sum(calls), 0, calls)

        # the driver waits for the next buffer, once
        for n in 1, 4, 64:
            rx.set_used_event(rx.used_idx)
            self.assertEqual(self.send_to_split_guest(rx, n), 1)
            self.assertEqual(self.send_to_split_guest(rx, n), 0)

        # the driver waits for the third buffer
        rx.set_used_event(rx.used_idx + 2)
        self.assertEqual(self.send_to_split_guest(rx, 2), 0)
        self.assertEqual(self.send_to_split_guest(rx, 1), 1)
        self.assertEqual(self.send_to_split_guest(rx, 1), 0)

        # the flags have no meaning
        rx.set_avail_flags(VRING_AVAIL_F_NO_INTERRUPT)
        rx.set_used_event(rx.used_idx)
        self.assertEqual(self.send_to_split_guest(rx, 4), 1)
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)

    def test_call_event_idx_packed(self):
        """Vhost User calls with event idx, on a packed ring"""
        rx = self.connect(VIRTIO_RING_F_EVENT_IDX | VIRTIO_F_RING_PACKED).rx

        # more than two laps, to have all the values of the wrap counters
        while rx.next_used < 2 * rx.size + rx.size // 2:
            rx.set_used_event(rx.next_used)
            self.assertEqual(self.send_to_packed_guest(rx, 5), 1, rx.next_used)
            calls = [self.send_to_packed_guest(rx, 5) for _ in range(5)]
            self.assertEqual(sum(calls), 0, (rx.next_used, calls))

        # the driver waits for the third buffer
        rx.set_used_event(rx.next_used + 2)
        self.assertEqual(self.send_to_packed_guest(rx, 2), 0)
        self.assertEqual(self.send_to_packed_guest(rx, 1), 1)
        self.assertEqual(self.send_to_packed_guest(rx, 1), 0)

        # nothing for a whole lap and a bit, then the next buffer
        rx.disable_calls()
        calls = [self.send_to_packed_guest(rx, 64) for _ in range(5)]
        self.assertEqual(sum(calls), 0, calls)
        rx.set_used_event(rx.next_used)
        self.assertEqual(self.send_to_packed_guest(rx, 1), 1)

    def test_call_event_idx_input(self):
        """Vhost User calls with event idx, for the packets of the driver"""
        tx = self.connect(VIRTIO_RING_F_EVENT_IDX).tx

        self.send_from_guest(tx, 4)
        self.assertEqual(tx.calls(), 1)
        for _ in range(3):
            for _ in range(20):
                self.send_from_guest(tx, 4)
            self.assertEqual(tx.calls(), 0)
            tx.set_used_event(tx.used_idx)
            self.send_from_guest(tx, 4)
            self.assertEqual(tx.calls(), 1)

    def test_kick_event_idx(self):
        """Vhost User kicks with event idx, on a split ring"""
        tx = self.connect(VIRTIO_RING_F_EVENT_IDX).tx

        # polling, there is no need for a kick after the first one
        kicks = [self.send_from_guest(tx, 4) for _ in range(20)]
        self.assertEqual(sum(kicks[1:]), 0, kicks)

        for mode in "interrupt", "adaptive":
            self.vapi.cli(f"set interface rx-mode {self.name} {mode}")
            # the queue is empty and idle, every burst needs a kick. The first
            # one can come while VPP still looks at what is left in the queue
            kicks = [self.send_from_guest(tx, 4) for _ in range(20)]
            self.assertEqual(sum(kicks[1:]), 19, kicks)

        # the flags have no meaning, unknown ones do not stop the queue
        self.vapi.cli(f"set interface rx-mode {self.name} interrupt")
        for flags in 2, VRING_AVAIL_F_NO_INTERRUPT | 2:
            tx.set_avail_flags(flags)
            kicks = [self.send_from_guest(tx, 4) for _ in range(20)]
            self.assertEqual(sum(kicks[1:]), 19, kicks)
            # and the input node sleeps when there is nothing to do
            self.vapi.cli("clear runtime")
            self.sleep(0.1)
            calls = [
                float(line.split()[-5])
                for line in self.vapi.cli("show runtime").splitlines()
                if line.startswith("vhost-user-input ")
            ]
            self.assertLess(sum(calls), 10, calls)
        tx.set_avail_flags(0)

        # packets which come while the mode changes, with no kick
        for _ in range(10):
            self.vapi.cli(f"set interface rx-mode {self.name} polling")
            self.send_from_guest(tx, 4)
            used_idx = tx.used_idx
            self.vapi.cli(f"set interface rx-mode {self.name} interrupt")
            if tx.add(200):
                tx.kick()
            self.wait_for("200 packets", lambda: tx.n_used(used_idx) == 200)


@unittest.skipIf(
    "vhost-user" in config.excluded_plugins, "Exclude vhost-user plugin tests"
)
class TestVhostUserCoalescing(VhostUserFrontendTestCase):
    """Vhost User notification coalescing Test Case"""

    # more than 32 frames, the time never expires after the first notification
    extra_vpp_config = ["vhost-user", "{", "coalesce-frames", "32"]
    extra_vpp_config += ["coalesce-time", "1000", "}"]

    def coalesce(self, rx, send, used_idx):
        # there was no notification yet, so the time has expired
        rx.set_used_event(used_idx())
        calls = send(rx, 4)

        def is_notified():
            nonlocal calls
            calls += rx.calls()
            return calls

        self.wait_for("first notification", is_notified)
        self.assertEqual(calls, 1)
        self.assertEqual(send(rx, 64), 0)

        # the driver waits, all the packets from then on count
        rx.set_used_event(used_idx())
        self.assertEqual(send(rx, 4), 0)
        self.assertEqual(send(rx, 28), 0)
        self.assertEqual(send(rx, 1), 1)
        self.assertEqual(send(rx, 64), 0)

    def test_coalesce_event_idx(self):
        """Vhost User coalescing with event idx, on a split ring"""
        rx = self.connect(VIRTIO_RING_F_EVENT_IDX).rx
        self.coalesce(rx, self.send_to_split_guest, lambda: rx.used_idx)

        # the driver takes the packets before it is notified of them
        rx.set_used_event(rx.used_idx)
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        rx.set_used_event(rx.used_idx + 100)
        self.assertEqual(self.send_to_split_guest(rx, 64), 0)
        self.assertEqual(self.send_to_split_guest(rx, 36), 0)
        self.assertEqual(self.send_to_split_guest(rx, 33), 1)

    def test_coalesce_unknown_last_kick(self):
        """Vhost User coalescing when used_event is behind the start"""
        frontend = self.connect(VIRTIO_RING_F_EVENT_IDX)
        rx = frontend.rx
        self.coalesce(rx, self.send_to_split_guest, lambda: rx.used_idx)

        # the ring starts again at its used index, used_event is behind it. The
        # first notification has to come, no matter how many bursts it takes
        frontend.set_vring_addr(rx)
        frontend.sync()
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        self.assertEqual(self.send_to_split_guest(rx, 25), 1)
        self.assertEqual(self.send_to_split_guest(rx, 64), 0)

        # the same with packets which were waiting at that time
        rx.set_used_event(rx.used_idx)
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        frontend.set_vring_addr(rx)
        frontend.sync()
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        self.assertEqual(self.send_to_split_guest(rx, 25), 1)

        # and with packets which came when there was no way to notify
        rx.set_used_event(rx.used_idx)
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        frontend.set_vring_call(rx, None)
        frontend.sync()
        self.assertEqual(self.send_to_split_guest(rx, 64), 0)
        frontend.set_vring_call(rx, rx.callfd)
        frontend.sync()
        self.assertEqual(self.send_to_split_guest(rx, 4), 0)
        self.assertEqual(self.send_to_split_guest(rx, 28), 0)
        self.assertEqual(self.send_to_split_guest(rx, 1), 1)
        self.assertEqual(self.send_to_split_guest(rx, 64), 0)

    def test_coalesce_event_idx_packed(self):
        """Vhost User coalescing with event idx, on a packed ring"""
        rx = self.connect(VIRTIO_RING_F_EVENT_IDX | VIRTIO_F_RING_PACKED).rx
        self.coalesce(rx, self.send_to_packed_guest, lambda: rx.next_used)

        # the driver polls again before it is notified
        rx.set_used_event(rx.next_used)
        self.assertEqual(self.send_to_packed_guest(rx, 4), 0)
        rx.disable_calls()
        self.assertEqual(self.send_to_packed_guest(rx, 64), 0)
        rx.set_used_event(rx.next_used)
        self.assertEqual(self.send_to_packed_guest(rx, 4), 0)
        self.assertEqual(self.send_to_packed_guest(rx, 29), 1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
