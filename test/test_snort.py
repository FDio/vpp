from asfframework import VppTestRunner
from framework import VppTestCase
import array
import mmap
import os
import socket
import struct
import unittest
from config import config
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

VERDICT_PASS = 0
VERDICT_BLOCK = 1


class SnortDaqClient:
    """Minimal snort DAQ client, speaks the protocol in daq_vpp_shared.h"""

    def __init__(self, path, input_name, daq_vpp_version):
        self.daq_vpp_version = daq_vpp_version
        self.fds, self.maps, self.bpools, self.qpairs = [], [], [], []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.sock.connect(path)
        # connect as libdaq 3.0.21, with one instance in inline mode
        r, _ = self.request(
            1, struct.pack("=IH2xII", 0x03001500, 1, 2, daq_vpp_version)
        )
        for i in range(struct.unpack_from("=H", r)[0]):
            r, fds = self.request(2, struct.pack("=B", i), 1)
            self.bpools.append(self.map(fds[0], struct.unpack_from("=Q", r, 8)[0]))
        r, fds = self.request(3, input_name.encode(), 1)
        input_index, shm_size, n_qpairs = struct.unpack_from("=H6xQH", r)
        self.shm = self.map(fds[0], shm_size)
        for i in range(n_qpairs):
            r, fds = self.request(4, struct.pack("=HH", input_index, i), 2)
            log2_qsz, hdr, enq, deq = struct.unpack_from("=B3xIII", r, 8)
            qp = dict(mask=(1 << log2_qsz) - 1, hdr=hdr, enq=enq, deq=deq)
            qp.update(tail=0, deq_head=0, deq_fd=fds[1])
            self.qpairs.append(qp)

    def request(self, msg_type, data, n_fds=0):
        self.sock.send(struct.pack("=B3x32s", msg_type, data))
        msg, anc, _, _ = self.sock.recvmsg(256, 256)
        fds = []
        for level, kind, d in anc:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds.extend(array.array("i", d[: len(d) - len(d) % 4]))
        self.fds.extend(fds)
        if msg[0] != msg_type or msg[1] != 0 or len(fds) != n_fds:
            raise Exception("request %u failed: %u" % (msg_type, msg[1]))
        return msg[8:], fds

    def map(self, fd, size):
        m = mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        self.maps.append(m)
        return m

    def desc(self, qp, slot):
        """Index, offset, length, buffer pool and n_segs of a slot's descriptor"""
        ring_slot = qp["enq"] + (slot & qp["mask"]) * 2
        index = struct.unpack_from("=H", self.shm, ring_slot)[0]
        d = struct.unpack_from("=IHBB", self.shm, qp["hdr"] + 128 + index * 24)
        return (index,) + d

    def recv(self):
        """Returns (qpair, head descriptor, n_segs, data) of the new packets"""
        pkts = []
        for qp in self.qpairs:
            head = struct.unpack_from("=Q", self.shm, qp["hdr"])[0]
            while qp["tail"] != head:
                index, offset, length, bp, n_segs = self.desc(qp, qp["tail"])
                data = self.bpools[bp][offset : offset + length]
                qp["tail"] += 1
                # clients before version 4 don't know about n_segs
                for i in range(1, n_segs if self.daq_vpp_version >= 4 else 1):
                    _, offset, length, bp, _ = self.desc(qp, qp["tail"])
                    data += self.bpools[bp][offset : offset + length]
                    qp["tail"] += 1
                pkts.append((qp, index, n_segs, data))
        return pkts

    def verdict(self, qp, index, verdict):
        struct.pack_into("=I", self.shm, qp["hdr"] + 128 + index * 24 + 8, verdict)
        slot = qp["deq"] + (qp["deq_head"] & qp["mask"]) * 2
        struct.pack_into("=H", self.shm, slot, index)
        qp["deq_head"] += 1
        struct.pack_into("=Q", self.shm, qp["hdr"] + 64, qp["deq_head"])
        os.write(qp["deq_fd"], struct.pack("=Q", 1))

    def close(self):
        self.sock.close()
        for m in self.maps:
            m.close()
        for fd in self.fds:
            os.close(fd)


@unittest.skipIf("snort" in config.excluded_plugins, "Exclude snort plugin test")
class TestSnort(VppTestCase):
    """Simple Snort plugin test"""

    @classmethod
    def setUpClass(cls):
        super(TestSnort, cls).setUpClass()
        try:
            cls.create_pg_interfaces(range(4))
            for i in cls.pg_interfaces:
                i.config_ip4().resolve_arp()
                i.admin_down()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.unconfig_ip4()
        super(TestSnort, cls).tearDownClass()

    def test_snort_cli(self):
        # TODO: add a test with packets
        # { cli command : part of the expected reply }
        commands_replies = {
            "snort create-instance name snortTest queue-size 16 on-disconnect drop": "",
            "snort create-instance name snortTest2 queue-size 16 on-disconnect pass": "",
            "snort attach instance snortTest interface pg0 output": "",
            "snort attach instance snortTest2 interface pg1 input": "",
            "snort attach instance snortTest2 interface pg3 inout": "",
            "show snort instances": "snortTest",
            "show snort interfaces": "pg0",
            "show snort clients": "number of clients",
            "snort detach instance snortTest interface pg0 output": "",
            "snort detach instance snortTest2 interface pg1 input": "",
            "snort detach instance snortTest2 interface pg3 inout": "",
            "snort delete instance snortTest": "",
            "snort delete instance snortTest2": "",
        }

        for command, reply in commands_replies.items():
            actual_reply = self.vapi.cli(command)
            self.assertIn(reply, actual_reply)

    def pkts(self, src, dst, sizes):
        return [
            Ether(src=src.remote_mac, dst=src.local_mac)
            / IP(src=src.remote_ip4, dst=dst.remote_ip4)
            / UDP(sport=1234, dport=5678)
            / Raw(b"x" * n)
            for n in sizes
        ]

    def err_counter(self, reason):
        return self.statistics.get_err_counter("/err/snort-enq/" + reason)

    def snort_start(self, name, drop_on_disconnect, daq_vpp_version):
        rv = self.vapi.snort_instance_create_v2(
            queue_size=16,
            qpairs_per_thread=1,
            drop_bitmap=1 << VERDICT_BLOCK,
            drop_on_disconnect=drop_on_disconnect,
            name=name,
        )
        self.vapi.snort_interface_attach(
            instance_index=rv.instance_index,
            sw_if_index=self.pg0.sw_if_index,
            snort_dir=1,
        )
        for i in self.pg_interfaces[:2]:
            i.admin_up()
            i.resolve_arp()
        path = os.path.join(self.tempdir, "snort.sock")
        client = SnortDaqClient(path, name, daq_vpp_version)
        self.addCleanup(self.snort_stop, name, client)
        reply = self.vapi.cli("show snort clients")
        self.assertIn("DAQ VPP version: %u" % daq_vpp_version, reply)
        return client

    def snort_stop(self, name, client):
        client.close()
        for _ in range(100):
            if "number of clients: 0" in self.vapi.cli("show snort clients"):
                break
            self.sleep(0.01)
        for i in self.pg_interfaces[:2]:
            i.admin_down()
        self.vapi.snort_interface_detach(sw_if_index=self.pg0.sw_if_index)
        self.vapi.cli("snort delete instance " + name)

    def test_snort_chained(self):
        """Chained packets are sent in chains of descriptors"""
        client = self.snort_start("snortChain", 1, 4)
        pkts = self.pkts(self.pg0, self.pg1, (100, 4000, 8900))
        self.pg0.add_stream(pkts)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

        rx = client.recv()
        self.assertEqual([d for _, _, _, d in rx], [bytes(p[IP]) for p in pkts])
        self.assertEqual([n > 1 for _, _, n, _ in rx], [False, True, True])
        n_free = 16 - sum(n for _, _, n, _ in rx)
        reply = self.vapi.cli("show snort instances")
        self.assertIn("descriptors: total 16 free %u" % n_free, reply)

        # the verdict of the head descriptor applies to the whole packet
        verdicts = (VERDICT_PASS, VERDICT_BLOCK, VERDICT_PASS)
        for (qp, index, _, _), verdict in zip(rx, verdicts):
            client.verdict(qp, index, verdict)
        out = self.pg1.get_capture(2)
        self.assertEqual([len(p) for p in out], [142, 8942])
        self.assertEqual(bytes(out[1][Raw]), bytes(pkts[2][Raw]))
        reply = self.vapi.cli("show snort instances")
        self.assertIn("descriptors: total 16 free 16", reply)

    def test_snort_chained_old_client(self):
        """Chained packets are not sent to clients before version 4"""
        client = self.snort_start("snortOld", 0, 0)
        n_not_sent = self.err_counter("chain not supported by client")
        pkts = self.pkts(self.pg0, self.pg1, (100, 4000, 8900))
        self.pg0.add_stream(pkts)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()

        # chained packets pass, as the instance does without a client
        rx = client.recv()
        self.assertEqual([(n, d) for _, _, n, d in rx], [(1, bytes(pkts[0][IP]))])
        n_not_sent = self.err_counter("chain not supported by client") - n_not_sent
        self.assertEqual(n_not_sent, 2)
        client.verdict(rx[0][0], rx[0][1], VERDICT_PASS)
        out = self.pg1.get_capture(3)
        self.assertEqual(sorted(len(p) for p in out), [142, 4042, 8942])

    def test_snort_no_client(self):
        """Without a client, packets are passed or dropped"""
        n_no_client = self.err_counter("no snort client attached")
        rv = self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=0, name="snortPass"
        )
        self.vapi.snort_interface_attach(
            instance_index=rv.instance_index,
            sw_if_index=self.pg0.sw_if_index,
            snort_dir=1,
        )
        rv = self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=1, name="snortDrop"
        )
        self.vapi.snort_interface_attach(
            instance_index=rv.instance_index,
            sw_if_index=self.pg1.sw_if_index,
            snort_dir=1,
        )
        for i in self.pg_interfaces[:2]:
            i.admin_up()
            i.resolve_arp()

        sizes = (100, 4000)
        rx = self.send_and_expect(
            self.pg0, self.pkts(self.pg0, self.pg1, sizes), self.pg1
        )
        self.assertEqual(sorted(len(p) for p in rx), [142, 4042])
        self.send_and_assert_no_replies(self.pg1, self.pkts(self.pg1, self.pg0, sizes))
        n_no_client = self.err_counter("no snort client attached") - n_no_client
        self.assertEqual(n_no_client, 4)

        for i in self.pg_interfaces[:2]:
            i.admin_down()
            self.vapi.snort_interface_detach(sw_if_index=i.sw_if_index)
        self.vapi.cli("snort delete instance snortPass")
        self.vapi.cli("snort delete instance snortDrop")


@unittest.skipIf("snort" in config.excluded_plugins, "Exclude snort plugin test")
class TestSnortVapi(VppTestCase):
    """Snort plugin test [VAPI]"""

    @classmethod
    def setUpClass(cls):
        super(TestSnortVapi, cls).setUpClass()
        try:
            cls.create_pg_interfaces(range(2))
            for i in cls.pg_interfaces:
                i.config_ip4()
                i.resolve_arp()
                i.admin_down()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for i in cls.pg_interfaces:
            i.unconfig_ip4()
        super(TestSnortVapi, cls).tearDownClass()

    def test_snort_01_modes_set_interrupt(self):
        """Set mode to interrupt"""
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.snort_input_mode_set(input_mode=1)
            self.assertEqual(reply.retval, -126)
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.snort_input_mode_get()
            self.assertEqual(reply.retval, -126)

    def test_snort_02_modes_set_polling(self):
        """Set mode to polling"""
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.snort_input_mode_set(input_mode=0)
            self.assertEqual(reply.retval, -126)
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.snort_input_mode_get()
            self.assertEqual(reply.retval, -126)

    def test_snort_03_create(self):
        """Create two snort instances"""
        reply = self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=0, name="snortTest0"
        )
        self.assertEqual(reply.instance_index, 0)
        reply = self.vapi.snort_instance_create(
            queue_size=32, drop_on_disconnect=1, name="snortTest1"
        )
        self.assertEqual(reply.instance_index, 1)
        reply = self.vapi.cli("show snort instances")
        self.assertIn("snortTest0", reply)
        self.assertIn("snortTest1", reply)
        self.vapi.snort_instance_delete(instance_index=1)
        self.vapi.snort_instance_delete(instance_index=0)

    def test_snort_04_attach_if(self):
        """Interfaces can be attached"""
        self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=0, name="snortTest0"
        )
        self.vapi.snort_instance_create(
            queue_size=32, drop_on_disconnect=1, name="snortTest1"
        )
        self.vapi.snort_interface_attach(instance_index=0, sw_if_index=1, snort_dir=1)
        self.vapi.snort_interface_attach(instance_index=0, sw_if_index=2, snort_dir=2)
        # verify attaching with an invalid direction is rejected
        try:
            reply = self.vapi.snort_interface_attach(
                instance_index=1, sw_if_index=2, snort_dir=4
            )
        except:
            pass
        else:
            self.assertNotEqual(reply.retval, 0)
        self.vapi.snort_interface_attach(instance_index=1, sw_if_index=2, snort_dir=3)
        reply = self.vapi.cli("show snort interfaces")
        self.assertIn("input instances:", reply)
        self.assertIn("pg0:	snortTest0", reply)
        self.assertIn("pg1:	snortTest1", reply)
        self.assertIn("output instances:", reply)
        self.assertIn("pg1:	snortTest1", reply)

        # verify attaching a previously attached interface is rejected
        try:
            reply = self.vapi.snort_interface_attach(
                instance_index=1, sw_if_index=2, snort_dir=2
            )
        except:
            pass
        else:
            self.assertNotEqual(reply.retval, 0)

        # verify attaching an invalid sw_if_index is rejected
        try:
            reply = self.vapi.snort_interface_attach(
                instance_index=1, sw_if_index=3, snort_dir=2
            )
        except:
            pass
        else:
            self.assertNotEqual(reply.retval, 0)
        reply = self.vapi.cli("show snort interfaces")
        self.assertIn("snortTest1", reply)
        self.vapi.snort_instance_delete(instance_index=1)
        self.vapi.snort_instance_delete(instance_index=0)

    def test_snort_05_delete_instance(self):
        """Instances can be deleted"""
        reply = self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=0, name="snortTest0"
        )
        self.assertEqual(reply.instance_index, 0)
        reply = self.vapi.snort_instance_delete(instance_index=0)
        self.assertEqual(reply.retval, 0)
        reply = self.vapi.cli("show snort interfaces")
        self.assertNotIn("snortTest0", reply)

    def test_snort_06_detach_if(self):
        """Interfaces can be detached"""
        reply = self.vapi.snort_instance_create(
            queue_size=8, drop_on_disconnect=0, name="snortTest0"
        )
        self.assertEqual(reply.instance_index, 0)
        reply = self.vapi.snort_instance_create(
            queue_size=128, drop_on_disconnect=1, name="snortTest1"
        )
        self.assertEqual(reply.instance_index, 1)
        reply = self.vapi.snort_interface_attach(
            instance_index=0, sw_if_index=1, snort_dir=1
        )
        reply = self.vapi.snort_interface_attach(
            instance_index=1, sw_if_index=1, snort_dir=2
        )
        reply = self.vapi.snort_interface_attach(
            instance_index=1, sw_if_index=2, snort_dir=3
        )
        # verify detaching an invalid sw_if_index is rejected
        try:
            reply = self.vapi.snort_interface_detach(sw_if_index=3)
        except:
            pass
        else:
            self.assertNotEqual(reply.retval, 0)
        reply = self.vapi.snort_interface_detach(sw_if_index=1)
        self.assertEqual(reply.retval, 0)
        reply = self.vapi.snort_interface_detach(sw_if_index=2)
        self.assertEqual(reply.retval, 0)
        self.assertNotIn("pg0", reply)
        self.assertNotIn("pg1", reply)
        self.vapi.snort_instance_delete(instance_index=1)
        self.vapi.snort_instance_delete(instance_index=0)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
