# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

"""Base of the tests which start VPP with a YAML startup config"""

import os
import subprocess
import tempfile

from config import config
from framework import VppTestCase


def has_plugin(name):
    return any(os.path.exists(os.path.join(d, name)) for d in config.vpp_plugin_dir)


class VppYamlTestCase(VppTestCase):
    """VPP is started with a YAML config which has the sections which every
    test needs, the CLI and API sockets, the threads and the plugins of the
    test framework, and the sections which yaml_sections () returns"""

    @classmethod
    def yaml_sections(cls):
        """the sections of the test, a string with the text of the YAML"""
        return ""

    @classmethod
    def setUpConstants(cls):
        super(VppYamlTestCase, cls).setUpConstants()
        workers = cls.get_vpp_worker_count()
        # the workers are placed in the reverse order of the cpus, to test
        # that the order of the list is the order of the workers
        cls.worker_cpus = list(reversed(cls.cpus[1 : workers + 1]))
        cpu = [
            "threads:",
            "  main: { cpu: %d }" % cls.cpus[0],
            "  barrier-timeout: 30",
        ]
        if workers:
            cpu += [
                "  workers:",
                "    cpus: '%s'" % ",".join(str(c) for c in cls.worker_cpus),
                "    name-prefix: vpp_w",
            ]
        text = """
process:
  mode: foreground
  syslog: false
  runtime-dir: %(tempdir)s
  coredump: { size: unlimited, full: true }
cli:
  listen: %(cli)s
api:
  socket: %(api)s
  trace: { enable: true, size: 4096 }
  queue: { length: 2048 }
statistics: { socket: %(stats)s }
memory: { main-heap: { size: 1536M, trace: false } }
event-logger: { events: 131072 }
buffers: { per-numa: 12000, default-data-size: 2048 }
logging:
  default: { level: notice }
  class:
    interface: { level: debug }
plugins:
  additional-path: [%(tempdir)s/plugins1, %(tempdir)s/plugins2]
  plugin:
    dpdk: { enable: false }
    rdma: { enable: false }
    lisp_unittest: { enable: true }
    unittest: { enable: true }
    auto_sdl_unittest: { enable: true }
""" % {
            "tempdir": cls.tempdir,
            "cli": cls.get_cli_sock_path(),
            "api": cls.get_api_sock_path(),
            "stats": cls.get_stats_sock_path(),
        }
        text += "\n".join(cpu) + "\n" + cls.yaml_sections()
        cls.yaml_path = os.path.join(cls.tempdir, "config.yaml")
        with open(cls.yaml_path, "w") as f:
            f.write(text)
        cls.vpp_cmdline = [config.vpp, "-c", cls.yaml_path]


class VppYamlBadConfigTestCase(VppTestCase):
    """The tests of a config which is applied with errors, VPP is started
    with it by the test"""

    def start_until(self, text, marker, plugins=()):
        """starts VPP with the sections of text and the plugins, which are the
        ones which are not disabled, and returns its output up to the line
        with marker"""
        d = tempfile.mkdtemp()
        path = os.path.join(d, "bad.yaml")
        with open(path, "w") as f:
            f.write(
                "process: { mode: foreground, runtime-dir: %s }\n"
                "api: { socket: %s/api.sock }\n"
                "statistics: { socket: %s/stats.sock }\n"
                "cli: { listen: %s/cli.sock }\n"
                "plugins: { default: disable, plugin: { %s } }\n"
                % (d, d, d, d, ", ".join("%s: { enable: true }" % p for p in plugins))
                + text
            )
        p = subprocess.Popen(
            [config.vpp, "-c", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            out = b""
            for line in p.stdout:
                out += line
                if marker in line:
                    break
        finally:
            p.kill()
            p.wait(timeout=60)
        return out
