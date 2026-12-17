#!/usr/bin/env python3

import json
import secrets
import unittest
from pathlib import Path
from tempfile import NamedTemporaryFile

from asfframework import VppAsfTestCase, VppTestRunner
from vpp_ip_route import VppIpRoute, VppRoutePath
from vpp_ipsec import VppIpsecInterface, VppIpsecSA, VppIpsecTunProtect
from vpp_lo_interface import VppLoInterface
from vpp_neighbor import VppNeighbor
from vpp_papi import VppEnum


class TestVppinfra(VppAsfTestCase):
    """Vppinfra Unit Test Cases"""

    @classmethod
    def setUpClass(cls):
        super(TestVppinfra, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestVppinfra, cls).tearDownClass()

    def setUp(self):
        super(TestVppinfra, self).setUp()

    def tearDown(self):
        super(TestVppinfra, self).tearDown()

    def test_bitmap_unittest(self):
        """Bitmap unit tests"""

        cmds = ["test bitmap"]

        for cmd in cmds:
            error = self.vapi.cli(cmd)
            if error:
                self.logger.critical(error)
                self.assertNotIn("failed", error)

    def test_memory_trace(self):
        """Memory Trace Test"""
        # Enable memory tracing on main-heap
        r = self.vapi.cli_return_response("memory-trace on main-heap")
        self.assertEqual(r.retval, 0, "Failed to enable memory-trace")

        # Do some allocations by creating a loopback interface
        r = self.vapi.cli_return_response("loopback create")
        self.assertEqual(r.retval, 0, "Failed to create loopback")

        # Show memory trace (should have some allocations)
        r = self.vapi.cli_return_response("show memory main-heap")
        self.assertEqual(r.retval, 0, "Failed to show memory")

        # Disable memory tracing - this is where the bug would trigger
        # an assertion failure in clib_mem_trace_main_free()
        r = self.vapi.cli_return_response("memory-trace off")
        self.assertEqual(r.retval, 0, "Failed to disable memory-trace")

        # Verify we can still do operations after disabling
        r = self.vapi.cli_return_response("show memory main-heap")
        self.assertEqual(r.retval, 0, "Failed to show memory after trace off")

        # Test enable/disable on multiple heaps
        r = self.vapi.cli_return_response(
            "memory-trace on main-heap api-segment stats-segment"
        )
        self.assertEqual(r.retval, 0, "Failed to enable memory-trace on all heaps")

        r = self.vapi.cli_return_response("memory-trace off")
        self.assertEqual(r.retval, 0, "Failed to disable memory-trace on all heaps")


class TestMemoryTraceIpsec(VppAsfTestCase):
    """IPsec configuration with statistics-heap memory tracing"""

    def _disable_stats_trace(self):
        if self.vpp_dead or self.vpp.poll() is not None:
            return
        reply = self.vapi.cli_return_response("memory-trace off")
        self.assertEqual(reply.retval, 0)

    def config_network(self):
        underlay = VppLoInterface(self)
        self.registry.register(underlay, self.logger)
        underlay.admin_up()
        underlay.config_ip4()
        peer = VppNeighbor(
            self,
            underlay.sw_if_index,
            underlay.remote_mac,
            underlay.remote_ip4,
            is_static=True,
        ).add_vpp_config()
        itf = VppIpsecInterface(self).add_vpp_config()
        itf.admin_up()
        itf.config_ip4()
        return underlay, peer, itf

    def config_sa_tun(self, underlay):
        crypto = VppEnum.vl_api_ipsec_crypto_alg_t
        integ = VppEnum.vl_api_ipsec_integ_alg_t
        proto = VppEnum.vl_api_ipsec_proto_t
        flags = VppEnum.vl_api_ipsec_sad_flags_t
        local, remote = underlay.local_ip4, underlay.remote_ip4
        sas = []
        for sa_id, spi, src, dst, sa_flags in (
            (100, 1000, local, remote, 0),
            (101, 1001, remote, local, flags.IPSEC_API_SAD_FLAG_IS_INBOUND),
        ):
            # Ephemeral keys are used only by this configuration fixture.
            sas.append(
                VppIpsecSA(
                    self,
                    id=sa_id,
                    spi=spi,
                    integ_alg=integ.IPSEC_API_INTEG_ALG_NONE,
                    integ_key=b"",
                    crypto_alg=crypto.IPSEC_API_CRYPTO_ALG_AES_GCM_256,
                    crypto_key=secrets.token_bytes(32),
                    proto=proto.IPSEC_API_PROTO_ESP,
                    tun_src=src,
                    tun_dst=dst,
                    flags=sa_flags,
                ).add_vpp_config()
            )
        return sas

    def config_protect(self, itf, sa_out, sa_in):
        protect = VppIpsecTunProtect(self, itf, sa_out, [sa_in])
        protect.add_vpp_config()
        route = VppIpRoute(
            self,
            "198.51.100.1",
            32,
            [VppRoutePath(itf.remote_ip4, itf.sw_if_index)],
        ).add_vpp_config()
        return protect, route

    def test_mem_trace_ipsec_setup(self):
        """Configure and remove IPv4 IPsec while tracing stats allocations"""
        reply = self.vapi.cli_return_response("memory-trace on stats-segment")
        self.assertEqual(reply.retval, 0)
        # Disable tracing after configuration cleanup, including test failures.
        self.addCleanup(self._disable_stats_trace)

        underlay, peer, itf = self.config_network()
        sa_out, sa_in = self.config_sa_tun(underlay)
        protect, route = self.config_protect(itf, sa_out, sa_in)

        objects = [underlay, peer, itf, sa_out, sa_in, protect, route]
        for obj in objects:
            self.assertTrue(obj.query_vpp_config(), obj.object_id())

        # The registry also handles partial setup failures in tearDown.
        self.registry.remove_vpp_config(self.logger)
        for obj in objects:
            self.assertFalse(obj.query_vpp_config(), obj.object_id())


class TestMemoryTraceSnapshot(VppAsfTestCase):
    """Memory trace snapshots"""

    def test_save_memory_trace_filename(self):
        """Memory trace snapshots exclude their own parsed filename"""
        self.vapi.cli("memory-trace on main-heap")
        self.addCleanup(self.vapi.cli, "memory-trace off")
        loopback = self.vapi.create_loopback()
        self.addCleanup(self.vapi.delete_loopback, sw_if_index=loopback.sw_if_index)

        for prefix in ("vpp-", "vpp-" + "x" * 64):
            with NamedTemporaryFile(mode="r", dir="/tmp", prefix=prefix) as snapshot:
                self.vapi.cli(f"save memory-trace {Path(snapshot.name).name}")
                traces = json.load(snapshot)

            if not traces:
                self.skipTest("Heap stack traces are unavailable")
            self.assertFalse(
                any(
                    frame.partition(" + ")[0] == "parse_string"
                    for trace in traces
                    for frame in trace["traceback"]
                ),
                "snapshot contains its own parsed filename",
            )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
