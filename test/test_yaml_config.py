#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

import json
import os
import subprocess
import tempfile
import time
import unittest

from asfframework import VppTestRunner
from framework import VppTestCase
from config import config
from vpp_yaml_testcase import VppYamlTestCase
from vpp_papi_provider import CliFailedCommandError


class TestYamlConfig(VppYamlTestCase):
    """YAML startup config of vlib and vnet, VPP is started with it"""

    @classmethod
    def yaml_sections(cls):
        return """
interfaces:
  lo0:
    type: loopback
    state: up
    tag: uplink
    ethernet: { max-frame-size: 9022, promiscuous: true }
    ip4: { address: 10.0.0.1/24, sec-addrs: [10.0.1.1/24], mtu: 1500 }
    ip6: { address: 2001:db8::1/64, mtu: 1280 }
  lo1:
    type: loopback
    ethernet: { address: 02:fe:00:00:00:77 }
    state: up
  lo2:
    type: loopback
    state: up
    ip4: { address: 10.100.0.1/24 }
  lo2.100:
    type: sub
    sub: { vlan: 100 }
    state: up
    ip4: { address: 10.101.0.1/24 }
"""

    def interface(self, name):
        for d in self.vapi.sw_interface_dump():
            if d.interface_name == name:
                return d
        self.fail("interface %s does not exist" % name)

    # vlib

    def test_on_startup(self):
        """show config on-startup shows what is not the default, all adds the rest"""
        out = self.vapi.cli("show config on-startup all")
        for s in (
            "size: 1536M",
            "events: 131072",
            "default: 12000",
            "length: 2048",
            "dpdk:",
            "default-data-size: 2048",
        ):
            self.assertIn(s, out)
        # without all only the values which are not the default are shown
        out = self.vapi.cli("show config on-startup")
        for s in ("size: 1536M", "default: 12000", "dpdk:"):
            self.assertIn(s, out)
        self.assertNotIn("default-data-size", out)

    def test_schema(self):
        """show config schema, also as a JSON Schema"""
        out = self.vapi.cli("show config schema memory")
        self.assertIn("main-heap", out)
        schema = json.loads(self.vapi.cli("show config schema | json"))
        for section in ("memory", "threads", "buffers", "interfaces"):
            self.assertIn(section, schema["properties"])

    def test_memory(self):
        """memory.main-heap.size"""
        self.assertIn("size 1.50g", self.vapi.cli("show memory main-heap"))

    def test_buffers(self):
        """buffers.per-numa, a single value is the default"""
        pool = [l for l in self.vapi.cli("show buffers").splitlines() if "numa-0" in l]
        self.assertEqual(len(pool), 1)
        total = int(pool[0].split()[5])
        self.assertGreaterEqual(total, 12000)
        self.assertLess(total, 16000)

    def test_threads(self):
        """threads.main.cpu and the workers on the cpus in the order given"""
        threads = self.vapi.cli("show threads")
        main = [l.split() for l in threads.splitlines() if "vpp_main" in l]
        self.assertEqual(int(main[0][3]), self.cpus[0])
        workers = self.get_vpp_worker_count()
        self.assertEqual(threads.count("vpp_w_"), workers)
        for i in range(workers):
            line = [l.split() for l in threads.splitlines() if "vpp_w_%d" % i in l]
            self.assertEqual(int(line[0][3]), self.worker_cpus[i])

    def test_plugins(self):
        """plugins.plugin enables and disables plugins"""
        out = self.vapi.cli("show plugins")
        self.assertIn("unittest_plugin.so", out)
        self.assertNotIn("dpdk_plugin.so", out)

    def test_schema_module(self):
        """show config schema module shows what a module registers"""
        out = self.vapi.cli("show config schema module vlib")
        self.assertIn("memory:", out)
        self.assertNotIn("router:", out)

    def test_plugins_path(self):
        """plugins.additional-path is a list of directories"""
        out = self.vapi.cli("show plugins")
        self.assertIn("%s/plugins1:%s/plugins2," % (self.tempdir, self.tempdir), out)

    # vnet

    def test_interface_basics(self):
        """interfaces: state, MTUs, tag, addresses"""
        d = self.interface("lo0")
        self.assertTrue(d.flags & 1)
        self.assertEqual(d.mtu[1:3], [1500, 1280])
        self.assertEqual(d.tag, "uplink")
        out = self.vapi.cli("show interface address")
        self.assertIn("L3 10.0.0.1/24", out)
        self.assertIn("L3 10.0.1.1/24", out)
        self.assertIn("L3 2001:db8::1/64", out)

    def test_ethernet(self):
        """ethernet: MAC address of an interface"""
        out = self.vapi.cli("show hardware-interfaces lo1")
        self.assertIn("02:fe:00:00:00:77", out)

    def test_sub_interface(self):
        """interfaces: sub-interface of an interface of the config"""
        d = self.interface("lo2.100")
        self.assertTrue(d.flags & 1)


class TestYamlConfigErrors(VppTestCase):
    """VPP refuses a config which is wrong, with a message which names the key"""

    @classmethod
    def setUpClass(cls):
        super(TestYamlConfigErrors, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestYamlConfigErrors, cls).tearDownClass()

    def start(self, text):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "bad.yaml")
        with open(path, "w") as f:
            f.write(
                "process: { mode: foreground, runtime-dir: %s }\n"
                "api: { socket: %s/api.sock }\n"
                "statistics: { socket: %s/stats.sock }\n"
                "cli: { listen: %s/cli.sock }\n" % (d, d, d, d) + text
            )
        p = subprocess.run(
            [config.vpp, "-c", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        return p.returncode, p.stdout.decode(errors="replace"), path

    def assert_refused(self, text, *expected):
        rc, out, path = self.start(text)
        for e in expected:
            self.assertIn(e, out)
        self.assertIn(path, out)

    def test_threads_cpus(self):
        """the cpus of the workers are a list without repeats and no count"""
        self.assert_refused(
            "threads: { main: { cpu: 1 }, workers: { cpus: '2,3,2' } }\n",
            "threads.workers.cpus",
            "cpu 2 is given twice",
        )
        self.assert_refused(
            "threads: { main: { cpu: 1 }, workers: { cpus: '5-3' } }\n",
            "range 5-3 is descending",
        )
        self.assert_refused(
            "threads: { main: { cpu: 1 }, workers: { cpus: '2,3', count: 2 } }\n",
            "count and cpus are both given",
        )
        self.assert_refused(
            "threads: { workers: { cpus: '2,3' } }\n",
            "main.cpu must be given",
        )

    def test_unknown_key(self):
        """a key which does not exist"""
        self.assert_refused("memory: { main-heap: { sise: 1G } }\n", "sise")

    def test_bad_value(self):
        """a value of the wrong type names the key, line and column"""
        self.assert_refused(
            "logging: { default: { level: loud } }\n",
            "logging.default.level",
            "loud",
        )

    def test_range(self):
        """a number out of range"""
        self.assert_refused(
            "buffers: { default-data-size: 0 }\n", "buffers.default-data-size"
        )

    def test_buffers_numa_node(self):
        """a numa node of buffers.per-numa out of range"""
        self.assert_refused(
            "buffers: { per-numa: { default: 1000, 99: 1000 } }\n", "buffers.per-numa"
        )

    def test_legacy_section(self):
        """a section of a legacy config names the sections which replace it"""
        self.assert_refused("unix: { nodaemon: true }\n", "legacy config", "cli")
        self.assert_refused("physmem: { max-size: 1G }\n", "legacy config", "memory")

    def test_plugin_file_name(self):
        """plugins are named without _plugin.so"""
        self.assert_refused(
            "plugins: { plugin: { dpdk_plugin.so: { enable: false } } }\n",
            "without _plugin.so",
        )

    def test_duplicate_key(self):
        """a duplicate key is an error, VPP does not start with the defaults"""
        self.assert_refused("memory: {}\nmemory: {}\n", "duplicate key 'memory'")

    def test_no_sockets_by_default(self):
        """VPP creates no socket which the config does not name"""
        d = tempfile.mkdtemp()
        path = os.path.join(d, "min.yaml")
        cli = os.path.join(d, "cli.sock")
        with open(path, "w") as f:
            f.write(
                "process: { mode: foreground, runtime-dir: %s, syslog: false }\n"
                "cli: { listen: %s }\n"
                "plugins: { default: disable }\n" % (d, cli)
            )
        vppctl = os.path.join(os.path.dirname(config.vpp), "vppctl")
        p = subprocess.Popen(
            [config.vpp, "-c", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        try:
            # the answer of the CLI says that the startup is done
            deadline = time.time() + 60
            out = ""
            while "vpp v" not in out and time.time() < deadline:
                if os.path.exists(cli):
                    r = subprocess.run(
                        [vppctl, "-s", cli, "show version"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=30,
                    )
                    out = r.stdout.decode(errors="replace")
                time.sleep(0.2)
            self.assertIn("vpp v", out)
            self.assertEqual(sorted(os.listdir(d)), ["cli.sock", "min.yaml"])
        finally:
            p.kill()
            p.wait(timeout=60)

    def test_interface_errors(self):
        """interface settings which can not be applied"""
        rc, out, _ = self.start(
            "plugins: { default: disable }\n"
            "interfaces:\n"
            "  lo0: { type: loopback, link-speed: 10X }\n"
        )
        self.assertIn("interfaces.lo0.link-speed", out)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
