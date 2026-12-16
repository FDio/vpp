#!/usr/bin/env python3

from __future__ import print_function
import logging
import sys
import os
import select
import signal
import subprocess
import unittest
import re
import glob
import json
import time
import faulthandler
import random
import copy
import platform
import shutil
from pathlib import Path
from collections import deque
from threading import Thread, Event
from inspect import getdoc, isclass
from traceback import format_exception
from logging import FileHandler, DEBUG, Formatter
from enum import Enum
from abc import ABC, abstractmethod
from typing import TypeVar
from vpp_running import use_running

from config import available_cpus, config, max_vpp_cores
import hook as hookmodule
from vpp_lo_interface import VppLoInterface
from vpp_papi_provider import VppPapiProvider
import vpp_papi
from vpp_papi.vpp_stats import VPPStats
from vpp_papi.vpp_transport_socket import VppTransportSocketIOError
from log import (
    RED,
    GREEN,
    YELLOW,
    double_line_delim,
    single_line_delim,
    get_logger,
    colorize,
)
from vpp_object import VppObjectRegistry
from util import get_core_path, is_core_present, is_recent_core
from test_result_code import TestResultCode

logger = logging.getLogger(__name__)

# Set up an empty logger for the testcase that can be overridden as necessary
null_logger = logging.getLogger("VppAsfTestCase")
null_logger.addHandler(logging.NullHandler())


if config.debug_framework:
    import debug_internal

"""
  Test framework module.

  The module provides a set of tools for constructing and running tests and
  representing the results.
"""


class VppDiedError(Exception):
    """exception for reporting that the subprocess has died."""

    signals_by_value = {
        v: k
        for k, v in signal.__dict__.items()
        if k.startswith("SIG") and not k.startswith("SIG_")
    }

    def __init__(self, rv=None, testcase=None, method_name=None):
        self.rv = rv
        self.signal_name = None
        self.testcase = testcase
        self.method_name = method_name

        try:
            self.signal_name = VppDiedError.signals_by_value[-rv]
        except (KeyError, TypeError):
            pass

        if testcase is None and method_name is None:
            in_msg = ""
        else:
            in_msg = " while running %s.%s" % (testcase, method_name)

        if self.rv:
            msg = "VPP subprocess died unexpectedly%s with return code: %d%s." % (
                in_msg,
                self.rv,
                " [%s]" % (self.signal_name if self.signal_name is not None else ""),
            )
        else:
            msg = "VPP subprocess died unexpectedly%s." % in_msg

        super(VppDiedError, self).__init__(msg)


def pump_output(testclass):
    """pump output from vpp stdout/stderr to proper queues"""
    stdout_fragment = ""
    stderr_fragment = ""
    # catch and ignore pump thread exception when running tests
    # against a running vpp
    try:
        stdout_fd = testclass.vpp.stdout.fileno()
        stderr_fd = testclass.vpp.stderr.fileno()
        wakeup_fd = testclass.pump_thread_wakeup_pipe[0]
        poller = select.poll()
        poller.register(stdout_fd, select.POLLIN)
        poller.register(stderr_fd, select.POLLIN)
        poller.register(wakeup_fd, select.POLLIN)
        while not testclass.pump_thread_stop_flag.is_set():
            readable = {fd for fd, _ in poller.poll()}
            if stdout_fd in readable:
                read = os.read(stdout_fd, 102400)
                if len(read) > 0:
                    split = read.decode("ascii", errors="backslashreplace").splitlines(
                        True
                    )
                    if len(stdout_fragment) > 0:
                        split[0] = "%s%s" % (stdout_fragment, split[0])
                    if len(split) > 0 and split[-1].endswith("\n"):
                        limit = None
                    else:
                        limit = -1
                        stdout_fragment = split[-1]
                    testclass.vpp_stdout_deque.extend(split[:limit])
                    if not config.cache_vpp_output:
                        for line in split[:limit]:
                            testclass.logger.info("VPP STDOUT: %s" % line.rstrip("\n"))
            if stderr_fd in readable:
                read = os.read(stderr_fd, 102400)
                if len(read) > 0:
                    split = read.decode("ascii", errors="backslashreplace").splitlines(
                        True
                    )
                    if len(stderr_fragment) > 0:
                        split[0] = "%s%s" % (stderr_fragment, split[0])
                    if len(split) > 0 and split[-1].endswith("\n"):
                        limit = None
                    else:
                        limit = -1
                        stderr_fragment = split[-1]

                    testclass.vpp_stderr_deque.extend(split[:limit])
                    if not config.cache_vpp_output:
                        for line in split[:limit]:
                            testclass.logger.error("VPP STDERR: %s" % line.rstrip("\n"))
                            # ignoring the dummy pipe here intentionally - the
                            # flag will take care of properly terminating the loop
    except AttributeError:
        pass


def _is_platform_aarch64():
    return platform.machine() == "aarch64"


is_platform_aarch64 = _is_platform_aarch64()


def _has_kernel_af_xdp_multi_buffer():
    """Check kernel >= 6.6 for AF_XDP multi-buffer socket support."""
    try:
        major, minor = (int(x) for x in platform.release().split("-")[0].split(".")[:2])
        return major > 6 or (major == 6 and minor >= 6)
    except (ValueError, IndexError):
        return False


has_kernel_af_xdp_multi_buffer = _has_kernel_af_xdp_multi_buffer()


class KeepAliveReporter(object):
    """
    Singleton object which reports test start to parent process
    """

    _shared_state = {}

    def __init__(self):
        self.__dict__ = self._shared_state
        self._pipe = None

    @property
    def pipe(self):
        return self._pipe

    @pipe.setter
    def pipe(self, pipe):
        if self._pipe is not None:
            raise Exception("Internal error - pipe should only be set once.")
        self._pipe = pipe

    def send_keep_alive(self, test, desc=None):
        """
        Write current test tmpdir & desc to keep-alive pipe to signal liveness
        """
        if self.pipe is None:
            # if not running forked..
            return

        if isclass(test):
            desc = "%s (%s)" % (desc, unittest.util.strclass(test))
        else:
            desc = test.id()

        self.pipe.send((desc, config.vpp, test.tempdir, test.vpp.pid))


class TestCaseTag(Enum):
    # marks the suites that must run at the end
    # using only a single test runner
    RUN_SOLO = 1
    # marks the suites broken on VPP multi-worker
    FIXME_VPP_WORKERS = 2
    # marks the suites broken when ASan is enabled
    FIXME_ASAN = 3
    # marks suites broken on debug vpp image
    FIXME_VPP_DEBUG = 4
    EXTENDED = 5


def create_tag_decorator(e):
    def decorator(cls):
        # Copy inherited tags before adding the tag so decorating a subclass
        # does not mutate its parent's tag list.
        cls.test_tags = list(getattr(cls, "test_tags", []))
        cls.test_tags.append(e)
        return cls

    return decorator


tag_run_solo = create_tag_decorator(TestCaseTag.RUN_SOLO)
tag_fixme_vpp_workers = create_tag_decorator(TestCaseTag.FIXME_VPP_WORKERS)

_Test = TypeVar("_Test")


def tag_extended(test: _Test) -> _Test:
    """Retain extended-test identity when unittest removes its skip gate."""
    test = create_tag_decorator(TestCaseTag.EXTENDED)(test)
    return unittest.skipUnless(config.extended, "part of extended tests")(test)


def is_extended_test(cls: type, method: str) -> bool:
    """Recognize extended classes and methods, including inherited markers."""
    return TestCaseTag.EXTENDED in getattr(
        cls, "test_tags", []
    ) or TestCaseTag.EXTENDED in getattr(getattr(cls, method), "test_tags", [])


_is_asan_build = None


def is_asan_build():
    """Detect whether VPP was built with AddressSanitizer.

    Mirrors the hs-test IsAsanBuild() helper: rather than trusting the
    VPP_EXTRA_CMAKE_ARGS env var (which is only set at build time and is not
    present when 'make test' runs in CI), inspect the installed libvppinfra
    shared object for __asan_* runtime symbols. The result is cached.
    """
    global _is_asan_build
    if _is_asan_build is not None:
        return _is_asan_build
    # Honor the build-time hint when it is available.
    if "DVPP_ENABLE_SANITIZE_ADDR=ON" in os.environ.get("VPP_EXTRA_CMAKE_ARGS", ""):
        _is_asan_build = True
        return _is_asan_build
    _is_asan_build = False
    pattern = f"{config.vpp_install_dir}/**/libvppinfra.so*"
    for path in glob.glob(pattern, recursive=True):
        try:
            with open(path, "rb") as f:
                if b"__asan_" in f.read():
                    _is_asan_build = True
                    break
        except OSError:
            continue
    return _is_asan_build


def tag_fixme_asan(cls):
    """Tag and skip a test or class known to be broken under ASan.

    Uses unittest.skipIf at decoration time (like tag_fixme_vpp_debug) so a
    tagged class is skipped before setUpClass runs.
    """
    cls = create_tag_decorator(TestCaseTag.FIXME_ASAN)(cls)
    return unittest.skipIf(is_asan_build(), "Skipping @tag_fixme_asan tests")(cls)


def tag_fixme_vpp_debug(cls):
    """Mark a class as skipped when using the debug VPP image."""
    cls = create_tag_decorator(TestCaseTag.FIXME_VPP_DEBUG)(cls)
    return unittest.skipIf(
        config.vpp_tag == "vpp_debug",
        "Skipping @tag_fixme_vpp_debug tests",
    )(cls)


class DummyVpp:
    returncode = None
    pid = 0xCAFEBAFE

    def poll(self):
        pass

    def terminate(self):
        pass


class CPUInterface(ABC):
    # Per-suite declarations live on the test classes as plain class
    # attributes (vpp_worker_count = N, helper_count = N). They are
    # deliberately NOT given defaults here: a suite frequently declares
    # them on a shared mixin/base that lands *after* CPUInterface in the
    # MRO, and a default value on CPUInterface would shadow it. Read
    # them through getattr() so an undeclared suite simply means zero.

    cpus = []  # [main, worker0, worker1, ...]
    helper_cpus = []  # [helper0, helper1, ...]
    skipped_due_to_cpu_lack = False

    @classmethod
    def get_vpp_worker_count(cls):
        return getattr(cls, "vpp_worker_count", 0)

    @classmethod
    def get_helper_count(cls):
        return getattr(cls, "helper_count", 0)

    @classmethod
    def get_cores_required(cls):
        # One physical core per VPP thread (main + each worker) and one per
        # helper slot. Measured in cores, not logical CPUs - see assign_cores.
        return 1 + cls.get_vpp_worker_count() + cls.get_helper_count()

    @classmethod
    def assign_cores(cls, cores):
        # cores is a list of physical cores, each a list of its sibling logical
        # CPU ids (core[0] is the primary thread). VPP threads take the primary
        # thread of a whole core each - the sibling is left idle so no other
        # thread shares a VPP core. Helpers get whole cores (both siblings) as a
        # pool to load-balance their own threads within.
        n = 1 + cls.get_vpp_worker_count()
        cls.cpus = [core[0] for core in cores[:n]]
        cls.helper_cpus = [cpu for core in cores[n:] for cpu in core]

    @classmethod
    def helper_affinity(cls):
        # CPU mask to apply to a spawned helper process. Returns the
        # full helper-CPU pool so the OS can load-balance the helper's
        # internal threads across it; the pool excludes VPP main and
        # worker CPUs, so VPP is never starved. Returns None when no
        # helper CPUs were reserved - the helper then runs on any CPU.
        return list(cls.helper_cpus) if cls.helper_cpus else None


@use_running
class VppAsfTestCase(CPUInterface, unittest.TestCase):
    """This subclass is a base class for VPP test cases that are implemented as
    classes. It provides methods to create and run test case.
    """

    extra_vpp_statseg_config = ""
    extra_vpp_config = []
    extra_vpp_plugin_config = []
    extra_vpp_heap_config = None
    logger = null_logger
    vapi_response_timeout = 5
    remove_configured_vpp_objects_on_tear_down = True

    @classmethod
    def has_tag(cls, tag):
        """if the test case has a given tag - return true"""
        try:
            return tag in cls.test_tags
        except AttributeError:
            pass
        return False

    @classmethod
    def is_tagged_run_solo(cls):
        """if the test case class is timing-sensitive - return true"""
        return cls.has_tag(TestCaseTag.RUN_SOLO)

    @classmethod
    def instance(cls):
        """Return the instance of this testcase"""
        return cls.test_instance

    @classmethod
    def set_debug_flags(cls, d):
        cls.gdbserver_port = 7777
        cls.debug_core = False
        cls.debug_gdb = False
        cls.debug_gdbserver = False
        cls.debug_all = False
        cls.debug_attach = False
        if d is None:
            return
        dl = d.lower()
        if dl == "core":
            cls.debug_core = True
        elif dl == "gdb" or dl == "gdb-all":
            cls.debug_gdb = True
        elif dl == "gdbserver" or dl == "gdbserver-all":
            cls.debug_gdbserver = True
        elif dl == "attach":
            cls.debug_attach = True
        else:
            raise Exception("Unrecognized DEBUG option: '%s'" % d)
        if dl == "gdb-all" or dl == "gdbserver-all":
            cls.debug_all = True

    @classmethod
    def get_vpp_worker_count(cls):
        # A declaration anywhere in the suite's class hierarchy
        # (vpp_worker_count = N) wins - it is frequently set on a shared
        # mixin/base rather than the leaf test class, so use attribute
        # lookup, which walks the whole MRO. CPUInterface deliberately
        # carries no default, so hasattr is true only for a real
        # declaration. Otherwise take the global config default, unless
        # the test is tagged as incompatible with workers.
        if hasattr(cls, "vpp_worker_count"):
            return cls.vpp_worker_count
        if cls.has_tag(TestCaseTag.FIXME_VPP_WORKERS):
            return 0
        return config.vpp_worker_count

    @classmethod
    def setUpConstants(cls):
        """Set-up the test case class based on environment variables"""
        cls.step = config.step
        cls.plugin_path = ":".join(config.vpp_plugin_dir)
        cls.extern_plugin_path = ":".join(config.extern_plugin_dir)
        debug_cli = ""
        if cls.step or cls.debug_gdb or cls.debug_gdbserver:
            debug_cli = "cli-listen localhost:5002"
        size = re.search(r"\d+[gG]", config.coredump_size)
        if size:
            coredump_size = f"coredump-size {config.coredump_size}".lower()
        else:
            coredump_size = "coredump-size unlimited"
        default_variant = config.variant
        if default_variant is not None:
            default_variant = "default { variant %s 100 }" % default_variant
        else:
            default_variant = ""

        api_fuzzing = config.api_fuzz
        if api_fuzzing is None:
            api_fuzzing = "off"

        cls.vpp_cmdline = [
            config.vpp,
            "unix",
            "{",
            "nodaemon",
            "nosyslog",
            debug_cli,
            "full-coredump",
            coredump_size,
            "runtime-dir",
            cls.tempdir,
            "cli-listen ",
            cls.get_cli_sock_path(),
            " ",
            "}",
            "api-trace",
            "{",
            "on",
            "}",
            "api-segment",
            "{",
            "prefix",
            cls.get_api_segment_prefix(),
            "}",
            "cpu",
            "{",
            "main-core",
            str(cls.cpus[0]),
        ]
        if not (cls.debug_gdb or cls.debug_gdbserver or cls.debug_attach):
            # CI workers can be descheduled for more than the one-second
            # release-build default without a VPP worker being deadlocked.
            cls.vpp_cmdline.extend(["barrier-timeout", "5"])
        if cls.extern_plugin_path not in (None, ""):
            cls.extra_vpp_plugin_config.append("add-path %s" % cls.extern_plugin_path)
        if cls.get_vpp_worker_count():
            cls.vpp_cmdline.extend(
                ["corelist-workers", ",".join([str(x) for x in cls.cpus[1:]])]
            )
        cls.vpp_cmdline.extend(
            [
                "}",
            ]
        )
        if cls.extra_vpp_heap_config:
            cls.vpp_cmdline.extend(
                [
                    "memory",
                    "{",
                    "main-heap-size",
                    cls.extra_vpp_heap_config,
                    "}",
                ]
            )
        cls.vpp_cmdline.extend(
            [
                "physmem",
                "{",
                "max-size",
                "32m",
                "}",
                "statseg",
                "{",
                "socket-name",
                cls.get_stats_sock_path(),
                cls.extra_vpp_statseg_config,
                "}",
                "socksvr",
                "{",
                "socket-name",
                cls.get_api_sock_path(),
                "}",
                "node { ",
                default_variant,
                "}",
                "api-fuzz {",
                api_fuzzing,
                "}",
                "plugins",
                "{",
                "plugin",
                "dpdk_plugin.so",
                "{",
                "disable",
                "}",
                "plugin",
                "rdma_plugin.so",
                "{",
                "disable",
                "}",
                "plugin",
                "lisp_unittest_plugin.so",
                "{",
                "enable",
                "}",
                "plugin",
                "unittest_plugin.so",
                "{",
                "enable",
                "}",
                "plugin",
                "auto_sdl_unittest_plugin.so",
                "{",
                "enable",
                "}",
            ]
            + cls.extra_vpp_plugin_config
            + [
                "}",
            ]
        )

        if cls.extra_vpp_config is not None:
            cls.vpp_cmdline.extend(cls.extra_vpp_config)
        if not any(c.strip().startswith("sfdp") for c in cls.extra_vpp_config or []):
            # sfdp zeroes its session tables at startup, 2^19 sessions by
            # default; tests which configure sfdp choose their own size
            cls.vpp_cmdline.extend(["sfdp", "{", "sessions-log2", "10", "}"])

        if not cls.debug_attach:
            cls.logger.info("vpp_cmdline args: %s" % cls.vpp_cmdline)
            cls.logger.info("vpp_cmdline: %s" % " ".join(cls.vpp_cmdline))

    @classmethod
    def wait_for_enter(cls):
        if cls.debug_gdbserver:
            print(double_line_delim)
            print("Spawned GDB server with PID: %d" % cls.vpp.pid)
        elif cls.debug_gdb:
            print(double_line_delim)
            print("Spawned VPP with PID: %d" % cls.vpp.pid)
        else:
            cls.logger.debug("Spawned VPP with PID: %d" % cls.vpp.pid)
            return
        print(single_line_delim)
        print("You can debug VPP using:")
        if cls.debug_gdbserver:
            print(
                f"sudo gdb {config.vpp} "
                f"-ex 'target remote localhost:{cls.gdbserver_port}'"
            )
            print(
                "Now is the time to attach gdb by running the above "
                "command, set up breakpoints etc., then resume VPP from "
                "within gdb by issuing the 'continue' command"
            )
            cls.gdbserver_port += 1
        elif cls.debug_gdb:
            print(f"sudo gdb {config.vpp} -ex 'attach {cls.vpp.pid}'")
            print(
                "Now is the time to attach gdb by running the above "
                "command and set up breakpoints etc., then resume VPP from"
                " within gdb by issuing the 'continue' command"
            )
        print(single_line_delim)
        input("Press ENTER to continue running the testcase...")

    @classmethod
    def attach_vpp(cls):
        cls.vpp = DummyVpp()

    @classmethod
    def run_vpp(cls):
        cls.logger.debug(f"Assigned cpus: {cls.cpus}")
        cmdline = cls.vpp_cmdline

        if cls.debug_gdbserver:
            gdbserver = "/usr/bin/gdbserver"
            if not os.path.isfile(gdbserver) or not os.access(gdbserver, os.X_OK):
                raise Exception(
                    "gdbserver binary '%s' does not exist or is "
                    "not executable" % gdbserver
                )

            cmdline = [
                gdbserver,
                "localhost:{port}".format(port=cls.gdbserver_port),
            ] + cls.vpp_cmdline
            cls.logger.info("Gdbserver cmdline is %s", " ".join(cmdline))

        try:
            cls.vpp = subprocess.Popen(
                cmdline, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except subprocess.CalledProcessError as e:
            cls.logger.critical(
                "Subprocess returned with non-0 return code: (%s)", e.returncode
            )
            raise
        except OSError as e:
            cls.logger.critical(
                "Subprocess returned with OS error: (%s) %s", e.errno, e.strerror
            )
            raise
        except Exception as e:
            cls.logger.exception("Subprocess returned unexpected from %s:", cmdline)
            raise

        cls.wait_for_enter()

    @classmethod
    def wait_for_coredump(cls):
        vpp = getattr(cls, "vpp", None)
        corefile = get_core_path(cls.tempdir, vpp.pid if vpp else None)
        if is_recent_core(corefile):
            cls.logger.error("Waiting for coredump to complete: %s", corefile)
            curr_size = os.path.getsize(corefile)
            deadline = time.time() + 60
            ok = False
            while time.time() < deadline:
                cls.sleep(1)
                size = curr_size
                curr_size = os.path.getsize(corefile)
                if size == curr_size:
                    ok = True
                    break
            if not ok:
                cls.logger.error(
                    "Timed out waiting for coredump to complete: %s", corefile
                )
            else:
                cls.logger.error("Coredump complete: %s, size %d", corefile, curr_size)

    # The sockets are relative to the temporary directory, which is the
    # working directory of VPP, its runtime-dir, and of the test, so their
    # paths fit in sun_path whatever the length of the name of the test case.

    @classmethod
    def get_stats_sock_path(cls):
        return "stats.sock"

    @classmethod
    def get_api_sock_path(cls):
        return "api.sock"

    @classmethod
    def get_cli_sock_path(cls):
        return "cli.sock"

    @classmethod
    def get_memif_sock_path(cls):
        return "%s/memif.sock" % cls.tempdir

    @classmethod
    def get_api_segment_prefix(cls):
        return os.path.basename(cls.tempdir)  # Only used for VAPI

    @classmethod
    def get_tempdir(cls):
        if cls.debug_attach:
            tmpdir = f"{config.tmp_dir}/unittest-attach-gdb"
        else:
            tmpdir = f"{config.tmp_dir}/{get_testcase_dirname(cls.__name__)}"
            if config.wipe_tmp_dir:
                shutil.rmtree(tmpdir, ignore_errors=True)
            os.mkdir(tmpdir)
        return tmpdir

    @classmethod
    def create_file_handler(cls):
        if config.log_dir is None:
            cls.file_handler = FileHandler(f"{cls.tempdir}/log.txt")
            return

        logdir = f"{config.log_dir}/{get_testcase_dirname(cls.__name__)}"
        if config.wipe_tmp_dir:
            shutil.rmtree(logdir, ignore_errors=True)
        os.mkdir(logdir)
        cls.file_handler = FileHandler(f"{logdir}/log.txt")

    @classmethod
    def setUpClass(cls):
        """
        Perform class setup before running the testcase
        Remove shared memory files, start vpp and connect the vpp-api
        """
        super(VppAsfTestCase, cls).setUpClass()
        cls.logger = get_logger(cls.__name__)
        cls.logger.debug(f"--- START setUpClass() {cls.__name__} ---")
        random.seed(config.rnd_seed)
        if hasattr(cls, "parallel_handler"):
            cls.logger.addHandler(cls.parallel_handler)
            cls.logger.propagate = False
        cls.set_debug_flags(config.debug)
        cls.tempdir = cls.get_tempdir()
        cls.create_file_handler()
        cls.file_handler.setFormatter(
            Formatter(fmt="%(asctime)s,%(msecs)03d %(message)s", datefmt="%H:%M:%S")
        )
        cls.file_handler.setLevel(DEBUG)
        cls.logger.addHandler(cls.file_handler)
        cls.logger.debug("--- setUpClass() for %s called ---" % cls.__name__)
        os.chdir(cls.tempdir)
        cls.logger.info(
            "Temporary dir is %s, api socket is %s",
            cls.tempdir,
            os.path.join(cls.tempdir, cls.get_api_sock_path()),
        )
        cls.logger.debug("Random seed is %s", config.rnd_seed)
        cls.setUpConstants()
        # Pin this driver process onto its VPP main-thread CPU. The two
        # never run at once - a test either drives the API or moves
        # packets - so they share the core efficiently; VPP worker
        # threads and helper processes keep their own dedicated CPUs.
        if cls.cpus:
            os.sched_setaffinity(0, {cls.cpus[0]})
        cls.verbose = 0
        cls.vpp_dead = False
        cls.registry = VppObjectRegistry()
        cls.vpp_startup_failed = False
        cls.reporter = KeepAliveReporter()
        # need to catch exceptions here because if we raise, then the cleanup
        # doesn't get called and we might end with a zombie vpp
        try:
            if cls.debug_attach:
                cls.attach_vpp()
            else:
                cls.run_vpp()
            cls.reporter.send_keep_alive(cls, "setUpClass")
            VppTestResult.current_test_case_info = TestCaseInfo(
                cls.logger, cls.tempdir, cls.vpp.pid, config.vpp
            )
            cls.vpp_stdout_deque = deque()
            cls.vpp_stderr_deque = deque()
            if not cls.debug_attach:
                cls.pump_thread_stop_flag = Event()
                cls.pump_thread_wakeup_pipe = os.pipe()
                cls.pump_thread = Thread(target=pump_output, args=(cls,))
                cls.pump_thread.daemon = True
                cls.pump_thread.start()
            if cls.debug_gdb or cls.debug_gdbserver or cls.debug_attach:
                cls.vapi_response_timeout = 0
            cls.vapi = VppPapiProvider(cls.__name__, cls, cls.vapi_response_timeout)
            if cls.step:
                hook = hookmodule.StepHook(cls)
            elif config.vpp_tag == "vpp_debug":
                hook = hookmodule.TraceHook(cls)
            else:
                hook = hookmodule.PollHook(cls)
            cls.vapi.register_hook(hook)
            cls.statistics = VPPStats(socketname=cls.get_stats_sock_path())
            try:
                hook.poll_vpp()
            except VppDiedError:
                cls.wait_for_coredump()
                cls.vpp_startup_failed = True
                cls.logger.critical(
                    "VPP died shortly after startup, check the"
                    " output to standard error for possible cause"
                )
                raise
            try:
                rx_qlen = getattr(cls, "rx_qlen", None)
                kwargs = {} if rx_qlen is None else {"rx_qlen": rx_qlen}
                cls.vapi.connect(**kwargs)
            except (vpp_papi.VPPIOError, Exception) as e:
                cls.logger.debug("Exception connecting to vapi: %s" % e)
                cls.vapi.disconnect()

                if cls.debug_gdbserver:
                    print(
                        colorize(
                            "You're running VPP inside gdbserver but "
                            "VPP-API connection failed, did you forget "
                            "to 'continue' VPP from within gdb?",
                            RED,
                        )
                    )
                raise e
            if cls.debug_attach:
                last_line = cls.vapi.cli("show thread").split("\n")[-2]
                cls.vpp_worker_count = int(last_line.split()[0])
                print("Detected VPP with %s workers." % cls.vpp_worker_count)
        except vpp_papi.VPPRuntimeError as e:
            cls.logger.debug("%s" % e)
            cls.quit()
            raise e
        except Exception as e:
            cls.logger.debug("Exception connecting to VPP: %s" % e)
            cls.quit()
            raise e
        cls.logger.debug(f"--- END setUpClass() {cls.__name__} ---")

    @classmethod
    def _debug_quit(cls):
        if cls.debug_gdbserver or cls.debug_gdb:
            try:
                cls.vpp.poll()

                if cls.vpp.returncode is None:
                    print()
                    print(double_line_delim)
                    print("VPP or GDB server is still running")
                    print(single_line_delim)
                    input(
                        "When done debugging, press ENTER to kill the "
                        "process and finish running the testcase..."
                    )
            except AttributeError:
                pass

    @classmethod
    def quit(cls):
        """
        Disconnect vpp-api, kill vpp and cleanup shared memory files
        """
        cls._debug_quit()

        # Get timeout from environment or use default (None = wait forever)
        # Set VPP_TEARDOWN_TIMEOUT to enable timeout (e.g., 30 for 30 seconds)
        thread_join_timeout = os.environ.get("VPP_TEARDOWN_TIMEOUT")
        if thread_join_timeout:
            thread_join_timeout = float(thread_join_timeout)
            cls.logger.info(
                f"Using thread join timeout: {thread_join_timeout}s "
                f"from VPP_TEARDOWN_TIMEOUT"
            )
        else:
            thread_join_timeout = None

        # first signal that we want to stop the pump thread, then wake it up
        if hasattr(cls, "pump_thread_stop_flag"):
            cls.pump_thread_stop_flag.set()
        if hasattr(cls, "pump_thread_wakeup_pipe"):
            os.write(cls.pump_thread_wakeup_pipe[1], b"ding dong wake up")
        if hasattr(cls, "pump_thread"):
            cls.logger.debug(f"[{cls.__name__}] Waiting for pump thread to stop...")
            cls.pump_thread.join(timeout=thread_join_timeout)
            if thread_join_timeout and cls.pump_thread.is_alive():
                cls.logger.error(
                    f"[{cls.__name__}] PUMP THREAD TIMEOUT after "
                    f"{thread_join_timeout}s - thread did not stop!"
                )
        if hasattr(cls, "vpp_stderr_reader_thread"):
            cls.logger.debug(f"[{cls.__name__}] Waiting for stderr pump to stop...")
            cls.vpp_stderr_reader_thread.join(timeout=thread_join_timeout)
            if thread_join_timeout and cls.vpp_stderr_reader_thread.is_alive():
                cls.logger.error(
                    f"[{cls.__name__}] STDERR PUMP THREAD TIMEOUT after "
                    f"{thread_join_timeout}s - thread did not stop!"
                )

        if hasattr(cls, "vpp"):
            if hasattr(cls, "vapi"):
                cls.logger.debug(cls.vapi.vpp.get_stats())
                cls.logger.debug("Disconnecting class vapi client on %s", cls.__name__)
                cls.vapi.disconnect()
                cls.logger.debug("Deleting class vapi attribute on %s", cls.__name__)
                del cls.vapi
            cls.vpp.poll()
            if not cls.debug_attach and cls.vpp.returncode is None:
                cls.wait_for_coredump()
                cls.logger.debug("Sending TERM to vpp")
                cls.vpp.terminate()
                cls.logger.debug("Waiting for vpp to die")
                try:
                    outs, errs = cls.vpp.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    cls.vpp.kill()
                    outs, errs = cls.vpp.communicate()
            cls.logger.debug("Deleting class vpp attribute on %s", cls.__name__)
            if not cls.debug_attach:
                cls.vpp.stdout.close()
                cls.vpp.stderr.close()
            del cls.vpp

        if cls.vpp_startup_failed:
            stdout_log = cls.logger.info
            stderr_log = cls.logger.critical
        else:
            stdout_log = cls.logger.info
            stderr_log = cls.logger.info

        if hasattr(cls, "vpp_stdout_deque"):
            stdout_log(single_line_delim)
            stdout_log("VPP output to stdout while running %s:", cls.__name__)
            stdout_log(single_line_delim)
            vpp_output = "".join(cls.vpp_stdout_deque)
            with open(cls.tempdir + "/vpp_stdout.txt", "w") as f:
                f.write(vpp_output)
            stdout_log("\n%s", vpp_output)
            stdout_log(single_line_delim)

        if hasattr(cls, "vpp_stderr_deque"):
            stderr_log(single_line_delim)
            stderr_log("VPP output to stderr while running %s:", cls.__name__)
            stderr_log(single_line_delim)
            vpp_output = "".join(cls.vpp_stderr_deque)
            with open(cls.tempdir + "/vpp_stderr.txt", "w") as f:
                f.write(vpp_output)
            stderr_log("\n%s", vpp_output)
            stderr_log(single_line_delim)

    @classmethod
    def tearDownClass(cls):
        """Perform final cleanup after running all tests in this test-case"""
        cls.logger.debug(f"--- START tearDownClass() {cls.__name__} ---")
        cls.reporter.send_keep_alive(cls, "tearDownClass")
        cls.quit()
        cls.file_handler.close()
        if config.debug_framework:
            debug_internal.on_tear_down_class(cls)
        cls.logger.debug(f"--- END tearDownClass() {cls.__name__} ---")

    def show_commands_at_teardown(self):
        """Allow subclass specific teardown logging additions."""
        self.logger.info("--- No test specific show commands provided. ---")

    def unlink_testcase_file(self, path):
        MAX_ATTEMPTS = 9
        retries = MAX_ATTEMPTS
        while retries > 0:
            retries = retries - 1
            self.logger.debug(f"Unlinking {path}")
            try:
                path.unlink()
            # Loop until unlink() fails with FileNotFoundError to ensure file is removed
            except FileNotFoundError:
                break
            except OSError:
                self.logger.debug(f"OSError: unlinking {path}")
                self.sleep(0.25, f"{retries} retries left")
        if retries == 0 and os.path.isfile(path):
            self.logger.error(
                f"Unable to delete testcase file in {MAX_ATTEMPTS} attempts: {path}"
            )
            raise OSError

    def tearDown(self):
        """Show various debug prints after each test"""
        self.logger.debug(
            f"--- START tearDown() {self.__class__.__name__}.{self._testMethodName}({self._testMethodDoc}) ---"
        )

        try:
            if not self.vpp_dead:
                self.logger.debug(self.vapi.cli("show trace max 100"))
                self.logger.info(self.vapi.ppcli("show interface"))
                self.logger.info(self.vapi.ppcli("show hardware"))
                self.logger.info(self.vapi.ppcli("show error"))
                self.logger.info(self.vapi.ppcli("show run"))
                self.logger.info(self.vapi.ppcli("show log"))
                self.logger.info(self.vapi.ppcli("show bihash"))
                self.logger.info("Logging testcase specific show commands.")
                self.show_commands_at_teardown()
                if self.remove_configured_vpp_objects_on_tear_down:
                    self.registry.remove_vpp_config(self.logger)
                # Save/Dump VPP api trace log
                m = self._testMethodName
                api_trace = "vpp_api_trace.%s.%d.log" % (m, self.vpp.pid)
                tmp_api_trace = "/tmp/%s" % api_trace
                vpp_api_trace_log = "%s/%s" % (self.tempdir, api_trace)
                self.logger.info(self.vapi.ppcli("api trace save %s" % api_trace))
                self.logger.info(
                    "Moving %s to %s\n" % (tmp_api_trace, vpp_api_trace_log)
                )
                shutil.move(tmp_api_trace, vpp_api_trace_log)
        except VppTransportSocketIOError:
            self.logger.debug(
                "VppTransportSocketIOError: Vpp dead. Cannot log show commands."
            )
            self.vpp_dead = True
        else:
            self.registry.unregister_all(self.logger)
        # Remove any leftover pcap files
        if hasattr(self, "pg_interfaces") and len(self.pg_interfaces) > 0:
            testcase_dir = os.path.dirname(self.pg_interfaces[0].out_path)
            for p in Path(testcase_dir).glob("pg*.pcap"):
                self.unlink_testcase_file(p)
        self.logger.debug(
            f"--- END tearDown() {self.__class__.__name__}.{self._testMethodName}('{self._testMethodDoc}') ---"
        )

    def setUp(self):
        """Clear trace before running each test"""
        super(VppAsfTestCase, self).setUp()
        self.logger.debug(
            f"--- START setUp() {self.__class__.__name__}.{self._testMethodName}('{self._testMethodDoc}') ---"
        )
        # Save testname include in pcap history filenames
        if hasattr(self, "pg_interfaces"):
            for i in self.pg_interfaces:
                i.test_name = self._testMethodName
        self.reporter.send_keep_alive(self)
        if self.vpp_dead:
            self.wait_for_coredump()
            raise VppDiedError(
                rv=None,
                testcase=self.__class__.__name__,
                method_name=self._testMethodName,
            )
        self.vpp_stdout_deque.append(
            "--- test setUp() for %s.%s(%s) starts here ---\n"
            % (self.__class__.__name__, self._testMethodName, self._testMethodDoc)
        )
        self.vpp_stderr_deque.append(
            "--- test setUp() for %s.%s(%s) starts here ---\n"
            % (self.__class__.__name__, self._testMethodName, self._testMethodDoc)
        )
        self.vapi.cli("clear trace")
        # store the test instance inside the test class - so that objects
        # holding the class can access instance methods (like assertEqual)
        type(self).test_instance = self
        self.logger.debug(
            f"--- END setUp() {self.__class__.__name__}.{self._testMethodName}('{self._testMethodDoc}') ---"
        )

    @classmethod
    def get_vpp_time(cls):
        # processes e.g. "Time now 2.190522, Wed, 11 Mar 2020 17:29:54 GMT"
        # returns float("2.190522")
        timestr = cls.vapi.cli("show clock")
        head, sep, tail = timestr.partition(",")
        head, sep, tail = head.partition("Time now")
        return float(tail)

    @classmethod
    def sleep_on_vpp_time(cls, sec):
        """Sleep according to time in VPP world"""
        # On a busy system with many processes
        # we might end up with VPP time being slower than real world
        # So take that into account when waiting for VPP to do something
        start_time = cls.get_vpp_time()
        while cls.get_vpp_time() - start_time < sec:
            cls.sleep(0.1)

    @classmethod
    def create_loopback_interfaces(cls, count):
        """
        Create loopback interfaces.

        :param count: number of interfaces created.
        :returns: List of created interfaces.
        """
        result = [VppLoInterface(cls) for i in range(count)]
        for intf in result:
            setattr(cls, intf.name, intf)
        cls.lo_interfaces = result
        return result

    def assert_equal(self, real_value, expected_value, name_or_class=None):
        if name_or_class is None:
            self.assertEqual(real_value, expected_value)
            return
        try:
            msg = "Invalid %s: %d('%s') does not match expected value %d('%s')"
            msg = msg % (
                getdoc(name_or_class).strip(),
                real_value,
                str(name_or_class(real_value)),
                expected_value,
                str(name_or_class(expected_value)),
            )
        except Exception:
            msg = "Invalid %s: %s does not match expected value %s" % (
                name_or_class,
                real_value,
                expected_value,
            )

        self.assertEqual(real_value, expected_value, msg)

    def assert_in_range(self, real_value, expected_min, expected_max, name=None):
        if name is None:
            msg = None
        else:
            msg = "Invalid %s: %s out of range <%s,%s>" % (
                name,
                real_value,
                expected_min,
                expected_max,
            )
        self.assertTrue(expected_min <= real_value <= expected_max, msg)

    def get_node_counters(self):
        """The node counters as given by "show errors", a list of dicts with
        name, count, unit, severity, node and reason"""
        return json.loads(self.vapi.cli("show errors | json"))

    def get_node_counter(self, node, reason):
        """The count of the node counter with the given reason, None if it is
        zero, as zero counters are not listed"""
        for c in self.get_node_counters():
            if c["node"] == node and c["reason"] == reason:
                return c["count"]
        return None

    def get_counter(self, counter):
        if counter.startswith("/"):
            counter_value = self.statistics.get_counter(counter)
        else:
            # the count of the first counter of the node on the first thread
            # where it is not zero
            rows = [
                c
                for c in json.loads(self.vapi.cli("show errors verbose | json"))
                if c["node"] == counter
            ]
            rows.sort(key=lambda c: (c["thread"], c["index"]))
            counter_value = rows[0]["count"] if rows else 0
        return counter_value

    def assert_error_counter_equal(self, counter, expected_value):
        counter_value = self.statistics[counter].sum()
        self.assert_equal(counter_value, expected_value, "error counter `%s'" % counter)

    def assert_counter_in_range(
        self, counter, expected_min, expected_max, thread=None, index=0
    ):
        c = self.get_counter(counter)
        if thread is not None:
            c = c[thread][index]
        else:
            c = sum(x[index] for x in c)
        if expected_min == expected_max:
            expected_value = expected_min
            self.logger.debug(
                "validate counter `%s[%s]', expected: %s, real value: %s"
                % (counter, index, expected_value, c)
            )
            self.assert_equal(c, expected_value, "counter `%s[%s]'" % (counter, index))
        else:
            assert (
                expected_min < expected_max
            ), f"invalid range: expected {expected_min} < {expected_max}"
            self.logger.debug(
                "validate counter `%s[%s]', expected: [%s-%s], real value: %s"
                % (counter, index, expected_min, expected_max, c)
            )
            self.assert_in_range(
                c, expected_min, expected_max, "counter `%s[%s]'" % (counter, index)
            )

    def assert_counter_equal(self, counter, expected_value, thread=None, index=0):
        return self.assert_counter_in_range(
            counter, expected_value, expected_value, thread, index
        )

    @classmethod
    def sleep(cls, timeout, remark=None):
        # /* Allow sleep(0) to maintain win32 semantics, and as decreed
        #  * by Guido, only the main thread can be interrupted.
        # */
        # https://github.com/python/cpython/blob/6673decfa0fb078f60587f5cb5e98460eea137c2/Modules/timemodule.c#L1892  # noqa
        if timeout == 0:
            # yield quantum
            if hasattr(os, "sched_yield"):
                os.sched_yield()
            else:
                time.sleep(0)
            return

        cls.logger.debug("Starting sleep for %es (%s)", timeout, remark)
        before = time.time()
        time.sleep(timeout)
        after = time.time()
        if after - before > 2 * timeout:
            cls.logger.error(
                "unexpected self.sleep() result - slept for %es instead of ~%es!",
                after - before,
                timeout,
            )

        cls.logger.debug(
            "Finished sleep (%s) - slept %es (wanted %es)",
            remark,
            after - before,
            timeout,
        )

    def virtual_sleep(self, timeout, remark=None):
        self.logger.debug("Moving VPP time by %s (%s)", timeout, remark)
        self.vapi.cli("set clock adjust %s" % timeout)

    def snapshot_stats(self, stats_diff):
        """Return snapshot of interesting stats based on diff dictionary."""
        stats_snapshot = {}
        for sw_if_index in stats_diff:
            for counter in stats_diff[sw_if_index]:
                stats_snapshot[counter] = self.statistics[counter]
        self.logger.debug(f"Took statistics stats_snapshot: {stats_snapshot}")
        return stats_snapshot

    def compare_stats_with_snapshot(self, stats_diff, stats_snapshot):
        """Assert appropriate difference between current stats and snapshot."""
        for sw_if_index in stats_diff:
            for cntr, diff in stats_diff[sw_if_index].items():
                if sw_if_index == "err":
                    self.assert_equal(
                        self.statistics[cntr].sum(),
                        stats_snapshot[cntr].sum() + diff,
                        f"'{cntr}' counter value (previous value: "
                        f"{stats_snapshot[cntr].sum()}, "
                        f"expected diff: {diff})",
                    )
                else:
                    try:
                        self.assert_equal(
                            self.statistics[cntr][:, sw_if_index].sum(),
                            stats_snapshot[cntr][:, sw_if_index].sum() + diff,
                            f"'{cntr}' counter value (previous value: "
                            f"{stats_snapshot[cntr][:, sw_if_index].sum()}, "
                            f"expected diff: {diff})",
                        )
                    except IndexError as e:
                        # if diff is 0, then this most probably a case where
                        # test declares multiple interfaces but traffic hasn't
                        # passed through this one yet - which means the counter
                        # value is 0 and can be ignored
                        if 0 != diff:
                            raise Exception(
                                f"Couldn't sum counter: {cntr} on sw_if_index: {sw_if_index}"
                            ) from e


def get_testcase_doc_name(test):
    return getdoc(test.__class__).splitlines()[0]


def get_test_description(descriptions, test):
    # parent's existence indicates that 'test' is a subtest
    parent_test = getattr(test, "test_case", None)
    if parent_test is not None:
        parent = get_test_description(descriptions, parent_test)
        return f"{parent} {test._subDescription()}"
    short_description = test.shortDescription()
    if descriptions and short_description:
        return short_description
    if descriptions:
        return get_testcase_doc_name(test)
    return str(test)


def get_failed_testcase_linkname(failed_dir, testcase_dirname):
    return os.path.join(failed_dir, f"{testcase_dirname}-FAILED")


def get_testcase_dirname(testcase_class_name):
    return f"vpp-unittest-{testcase_class_name}"


class TestCaseInfo(object):
    def __init__(self, logger, tempdir, vpp_pid, vpp_bin_path):
        self.logger = logger
        self.tempdir = tempdir
        self.vpp_pid = vpp_pid
        self.vpp_bin_path = vpp_bin_path
        self.core_crash_test = None


class VppTestResult(unittest.TestResult):
    """
    @property result_string
     String variable to store the test case result string.
    @property errors
     List variable containing 2-tuples of TestCase instances and strings
     holding formatted tracebacks. Each tuple represents a test which
     raised an unexpected exception.
    @property failures
     List variable containing 2-tuples of TestCase instances and strings
     holding formatted tracebacks. Each tuple represents a test where
     a failure was explicitly signalled using the TestCase.assert*()
     methods.
    """

    failed_test_cases_info = set()
    core_crash_test_cases_info = set()
    current_test_case_info = None

    def __init__(self, stream=None, descriptions=None, verbosity=None, runner=None):
        """
        :param stream File descriptor to store where to report test results.
            Set to the standard error stream by default.
        :param descriptions Boolean variable to store information if to use
            test case descriptions.
        :param verbosity Integer variable to store required verbosity level.
        """
        super(VppTestResult, self).__init__(stream, descriptions, verbosity)
        self.stream = stream
        self.descriptions = descriptions
        self.verbosity = verbosity
        self.result_code = TestResultCode.TEST_RUN
        self.result_string = None
        self.runner = runner
        self.printed = []
        self.subtest_failed_ids = set()

    def decodePcapFiles(self, test):
        if hasattr(test, "pg_interfaces") and len(test.pg_interfaces) > 0:
            testcase_dir = os.path.dirname(test.pg_interfaces[0].out_path)
            test.pg_interfaces[0].decode_pcap_files(
                testcase_dir, f"suite{test.__class__.__name__}"
            )
            test.pg_interfaces[0].decode_pcap_files(testcase_dir, test._testMethodName)

    def addSuccess(self, test):
        """
        Record a test succeeded result

        :param test:

        """
        self.log_result("addSuccess", test)
        if "all" == config.decode_pcaps:
            self.decodePcapFiles(test)
        unittest.TestResult.addSuccess(self, test)
        self.result_string = colorize("OK", GREEN)
        self.result_code = TestResultCode.PASS
        self.send_result_through_pipe(test, self.result_code)

    def addExpectedFailure(self, test, err):
        self.log_result("addExpectedFailure", test, err)
        if "none" != config.decode_pcaps:
            self.decodePcapFiles(test)
        super().addExpectedFailure(test, err)
        self.result_string = colorize("FAIL", GREEN)
        self.result_code = TestResultCode.EXPECTED_FAIL
        self.send_result_through_pipe(test, self.result_code)

    def addUnexpectedSuccess(self, test):
        self.log_result("addUnexpectedSuccess", test)
        if "none" != config.decode_pcaps:
            self.decodePcapFiles(test)
        super().addUnexpectedSuccess(test)
        self.result_string = colorize("OK", RED)
        self.result_code = TestResultCode.UNEXPECTED_PASS
        self.send_result_through_pipe(test, self.result_code)

    def addSkip(self, test, reason):
        """
        Record a test skipped.

        :param test:
        :param reason:

        """
        self.log_result("addSkip", test, reason=reason)
        unittest.TestResult.addSkip(self, test, reason)
        self.result_string = colorize("SKIP", YELLOW)

        if reason == "not enough cpus":
            self.result_code = TestResultCode.SKIP_CPU_SHORTAGE
        else:
            self.result_code = TestResultCode.SKIP
        self.send_result_through_pipe(test, self.result_code)

    def symlink_failed(self):
        if self.current_test_case_info:
            try:
                failed_dir = config.failed_dir
                link_path = get_failed_testcase_linkname(
                    failed_dir, os.path.basename(self.current_test_case_info.tempdir)
                )

                self.current_test_case_info.logger.debug(
                    "creating a link to the failed test"
                )
                self.current_test_case_info.logger.debug(
                    "os.symlink(%s, %s)"
                    % (self.current_test_case_info.tempdir, link_path)
                )
                if os.path.exists(link_path):
                    self.current_test_case_info.logger.debug("symlink already exists")
                else:
                    os.symlink(self.current_test_case_info.tempdir, link_path)

            except Exception as e:
                self.current_test_case_info.logger.error(e)

    def send_result_through_pipe(self, test, result):
        if hasattr(self, "test_framework_result_pipe"):
            pipe = self.test_framework_result_pipe
            if pipe:
                pipe.send((test.id(), result))

    def log_result(self, fn, test, err=None, reason=None):
        if self.current_test_case_info:
            if isinstance(test, unittest.suite._ErrorHolder):
                test_name = test.description
            else:
                test_name = "%s.%s(%s)" % (
                    test.__class__.__name__,
                    test._testMethodName,
                    test._testMethodDoc,
                )
            extra_msg = ""
            if err:
                extra_msg += f", error is {err}"
            if reason:
                extra_msg += f", reason is {reason}"
            self.current_test_case_info.logger.debug(
                f"--- {fn}() {test_name} called{extra_msg}"
            )
            if err:
                self.current_test_case_info.logger.debug(
                    "formatted exception is:\n%s" % "".join(format_exception(*err))
                )

    def add_error(self, test, err, result_code, subtest=None):
        self.result_code = result_code
        if result_code == TestResultCode.FAIL:
            self.log_result("addFailure", test, err=err)
            error_type_str = colorize("FAIL", RED)
        elif result_code == TestResultCode.ERROR:
            self.log_result("addError", test, err=err)
            error_type_str = colorize("ERROR", RED)
        else:
            raise Exception(f"Unexpected result code {result_code}")

        if "none" != config.decode_pcaps:
            self.decodePcapFiles(test)

        if subtest is not None:
            unittest.TestResult.addSubTest(self, test, subtest, err)
        elif result_code == TestResultCode.FAIL:
            unittest.TestResult.addFailure(self, test, err)
        else:
            unittest.TestResult.addError(self, test, err)
        if self.current_test_case_info:
            self.result_string = "%s [ temp dir used by test case: %s ]" % (
                error_type_str,
                self.current_test_case_info.tempdir,
            )
            self.symlink_failed()
            self.failed_test_cases_info.add(self.current_test_case_info)
            if is_core_present(
                self.current_test_case_info.tempdir,
                self.current_test_case_info.vpp_pid,
            ):
                if not self.current_test_case_info.core_crash_test:
                    if isinstance(test, unittest.suite._ErrorHolder):
                        test_name = str(test)
                    else:
                        test_name = "'{!s}' ({!s})".format(
                            get_testcase_doc_name(test), test.id()
                        )
                    self.current_test_case_info.core_crash_test = test_name
                self.core_crash_test_cases_info.add(self.current_test_case_info)
        else:
            self.result_string = "%s [no temp dir]" % error_type_str

        self.send_result_through_pipe(test, result_code)

    def addFailure(self, test, err):
        """
        Record a test failed result

        :param test:
        :param err: error message

        """
        self.add_error(test, err, TestResultCode.FAIL)

    def addError(self, test, err):
        """
        Record a test error result

        :param test:
        :param err: error message

        """
        self.add_error(test, err, TestResultCode.ERROR)

    def addSubTest(self, test, subtest, err):
        """
        Record a subtest result

        unittest reports a failing subtest only here: addFailure/addError
        are not called, and the parent test gets no addSuccess. Report the
        failure against the parent test, whose id the runner can filter on
        and rerun, once per test even when several subtests fail. The
        failure list keeps one entry per subtest, so each failing
        subtest's parameters are printed.

        :param test: parent test
        :param subtest: the failing subtest
        :param err: error info, None if the subtest passed

        """
        if err is None or err[0] is None:
            return
        if issubclass(err[0], test.failureException):
            result_code = TestResultCode.FAIL
        else:
            result_code = TestResultCode.ERROR

        if test.id() in self.subtest_failed_ids:
            self.log_result("addSubTest", test, err=err)
            unittest.TestResult.addSubTest(self, test, subtest, err)
            return
        self.subtest_failed_ids.add(test.id())
        self.add_error(test, err, result_code, subtest)

    def getDescription(self, test):
        """
        Get test description

        :param test:
        :returns: test description

        """
        return get_test_description(self.descriptions, test)

    def startTest(self, test):
        """
        Start a test

        :param test:

        """

        def print_header(test):
            if test.__class__ in self.printed:
                return

            test_doc = getdoc(test)
            if not test_doc:
                raise Exception("No doc string for test '%s'" % test.id())

            test_title = test_doc.splitlines()[0].rstrip()
            test_title = colorize(test_title, GREEN)
            if test.is_tagged_run_solo():
                test_title = colorize(f"SOLO RUN: {test_title}", YELLOW)

            # This block may overwrite the colorized title above,
            # but we want this to stand out and be fixed
            if test.has_tag(TestCaseTag.FIXME_VPP_WORKERS):
                test_title = colorize(f"FIXME with VPP workers: {test_title}", RED)

            if test.has_tag(TestCaseTag.FIXME_ASAN):
                test_title = colorize(f"FIXME with ASAN: {test_title}", RED)

            if hasattr(test, "vpp_worker_count"):
                if test.vpp_worker_count == 0:
                    test_title += " [main thread only]"
                elif test.vpp_worker_count == 1:
                    test_title += " [1 worker thread]"
                else:
                    test_title += f" [{test.vpp_worker_count} worker threads]"

            if test.__class__.skipped_due_to_cpu_lack:
                test_title = colorize(
                    f"{test_title} [skipped - not enough cpus, "
                    f"required={test.__class__.get_cores_required()} cores, "
                    f"available={max_vpp_cores} cores]",
                    YELLOW,
                )

            print(double_line_delim)
            print(test_title)
            print(double_line_delim)
            self.printed.append(test.__class__)

        print_header(test)
        self.start_test = time.time()
        unittest.TestResult.startTest(self, test)
        if self.verbosity > 0:
            self.stream.writeln("Starting " + self.getDescription(test) + " ...")
            self.stream.writeln(single_line_delim)

    def stopTest(self, test):
        """
        Called when the given test has been run

        :param test:

        """
        unittest.TestResult.stopTest(self, test)

        result_code_to_suffix = {
            TestResultCode.PASS: "",
            TestResultCode.FAIL: "",
            TestResultCode.ERROR: "",
            TestResultCode.SKIP: "",
            TestResultCode.TEST_RUN: "",
            TestResultCode.SKIP_CPU_SHORTAGE: "",
            TestResultCode.EXPECTED_FAIL: " [EXPECTED FAIL]",
            TestResultCode.UNEXPECTED_PASS: " [UNEXPECTED PASS]",
        }

        if self.verbosity > 0:
            self.stream.writeln(single_line_delim)
            self.stream.writeln(
                "%-96s%s%s"
                % (
                    self.getDescription(test),
                    self.result_string,
                    result_code_to_suffix[self.result_code],
                )
            )
            self.stream.writeln(single_line_delim)
        else:
            self.stream.writeln(
                "%-89s %4.2f %s%s"
                % (
                    self.getDescription(test),
                    time.time() - self.start_test,
                    self.result_string,
                    result_code_to_suffix[self.result_code],
                )
            )

        self.send_result_through_pipe(test, TestResultCode.TEST_RUN)

        if graceful_stop_requested and not self.shouldStop:
            now = time.time()
            self.stream.writeln(
                "%s,%03d Asked to stop (FAILFAST) - winding down after this test"
                % (time.strftime("%H:%M:%S", time.localtime(now)), int(now % 1 * 1000))
            )
            self.stop()

    def printErrors(self):
        """
        Print errors from running the test case
        """
        if len(self.errors) > 0 or len(self.failures) > 0:
            self.stream.writeln()
            self.printErrorList("ERROR", self.errors)
            self.printErrorList("FAIL", self.failures)

        # ^^ that is the last output from unittest before summary
        if not self.runner.print_summary:
            devnull = unittest.runner._WritelnDecorator(open(os.devnull, "w"))
            self.stream = devnull
            self.runner.stream = devnull

    def printErrorList(self, flavour, errors):
        """
        Print error list to the output stream together with error type
        and test case description.

        :param flavour: error type
        :param errors: iterable errors

        """
        for test, err in errors:
            self.stream.writeln(double_line_delim)
            self.stream.writeln("%s: %s" % (flavour, self.getDescription(test)))
            self.stream.writeln(single_line_delim)
            self.stream.writeln("%s" % err)


# Set when the parent process asks this child (via SIGUSR1) to wind down after
# the test currently in flight.
graceful_stop_requested = False


def _request_graceful_stop(signum, frame):
    global graceful_stop_requested
    graceful_stop_requested = True


class VppTestRunner(unittest.TextTestRunner):
    """
    A basic test runner implementation which prints results to standard error.
    """

    @property
    def resultclass(self):
        """Class maintaining the results of the tests"""
        return VppTestResult

    def __init__(
        self,
        keep_alive_pipe=None,
        descriptions=True,
        verbosity=1,
        result_pipe=None,
        failfast=False,
        buffer=False,
        resultclass=None,
        print_summary=True,
        **kwargs,
    ):
        # ignore stream setting here, use hard-coded stdout to be in sync
        # with prints from VppAsfTestCase methods ...
        super(VppTestRunner, self).__init__(
            sys.stdout, descriptions, verbosity, failfast, buffer, resultclass, **kwargs
        )
        KeepAliveReporter.pipe = keep_alive_pipe

        self.orig_stream = self.stream
        self.resultclass.test_framework_result_pipe = result_pipe

        self.print_summary = print_summary

    def _makeResult(self):
        return self.resultclass(self.stream, self.descriptions, self.verbosity, self)

    def run(self, test):
        """
        Run the tests

        :param test:

        """
        # Use the real stderr file descriptor. The test stream is a
        # multiprocessing queue whose fd must not receive unframed writes
        # from faulthandler.
        faulthandler.enable(file=sys.__stderr__, all_threads=True)
        faulthandler.register(signal.SIGUSR2, file=sys.__stderr__, all_threads=True)
        # the parent uses SIGUSR1 to ask us to stop after the current test
        signal.signal(signal.SIGUSR1, _request_graceful_stop)

        try:
            result = super(VppTestRunner, self).run(test)
        finally:
            faulthandler.unregister(signal.SIGUSR2)
        if not self.print_summary:
            self.stream = self.orig_stream
            result.stream = self.orig_stream
        return result


class Worker(Thread):
    def __init__(self, executable_args, logger, env=None, cpus=None, *args, **kwargs):
        super(Worker, self).__init__(*args, **kwargs)
        self.logger = logger
        self.args = executable_args
        self.cpus = cpus
        if hasattr(self, "testcase") and self.testcase.debug_all:
            if self.testcase.debug_gdbserver:
                self.args = [
                    "/usr/bin/gdbserver",
                    "localhost:{port}".format(port=self.testcase.gdbserver_port),
                ] + args
            elif self.testcase.debug_gdb and hasattr(self, "wait_for_gdb"):
                self.args.append(self.wait_for_gdb)
        self.app_bin = executable_args[0]
        self.app_name = os.path.basename(self.app_bin)
        if hasattr(self, "role"):
            self.app_name += " {role}".format(role=self.role)
        self.process = None
        self.result = None
        env = {} if env is None else env
        self.env = copy.deepcopy(env)

    def wait_for_enter(self):
        if not hasattr(self, "testcase"):
            return
        if self.testcase.debug_all and self.testcase.debug_gdbserver:
            print()
            print(double_line_delim)
            print(
                "Spawned GDB Server for '{app}' with PID: {pid}".format(
                    app=self.app_name, pid=self.process.pid
                )
            )
        elif self.testcase.debug_all and self.testcase.debug_gdb:
            print()
            print(double_line_delim)
            print(
                "Spawned '{app}' with PID: {pid}".format(
                    app=self.app_name, pid=self.process.pid
                )
            )
        else:
            return
        print(single_line_delim)
        print("You can debug '{app}' using:".format(app=self.app_name))
        if self.testcase.debug_gdbserver:
            print(
                "sudo gdb "
                + self.app_bin
                + " -ex 'target remote localhost:{port}'".format(
                    port=self.testcase.gdbserver_port
                )
            )
            print(
                "Now is the time to attach gdb by running the above "
                "command, set up breakpoints etc., then resume from "
                "within gdb by issuing the 'continue' command"
            )
            self.testcase.gdbserver_port += 1
        elif self.testcase.debug_gdb:
            print(
                "sudo gdb "
                + self.app_bin
                + " -ex 'attach {pid}'".format(pid=self.process.pid)
            )
            print(
                "Now is the time to attach gdb by running the above "
                "command and set up breakpoints etc., then resume from"
                " within gdb by issuing the 'continue' command"
            )
        print(single_line_delim)
        input("Press ENTER to continue running the testcase...")

    def run(self):
        executable = self.args[0]
        if not os.path.exists(executable) or not os.access(
            executable, os.F_OK | os.X_OK
        ):
            # Exit code that means some system file did not exist,
            # could not be opened, or had some other kind of error.
            self.result = os.EX_OSFILE
            raise EnvironmentError(
                "executable '%s' is not found or executable." % executable
            )
        self.logger.debug(
            "Running executable '{app}': '{cmd}'".format(
                app=self.app_name, cmd=" ".join(self.args)
            )
        )
        env = os.environ.copy()
        env.update(self.env)
        env["CK_LOG_FILE_NAME"] = "-"
        cpus = self.cpus

        def _preexec():
            os.setpgrp()
            # The driver pins itself to its VPP main core (see
            # setUpClass) and the child would inherit that pin. Helpers
            # run concurrently with VPP main, not in alternation, so
            # sharing that core would starve VPP. If the caller passed a
            # helper-CPU mask, pin to it (excludes VPP cores; lets the
            # OS load-balance the helper's threads within the mask).
            # Otherwise unpin so the child can run on any CPU this
            # process was allowed at startup.
            if cpus:
                os.sched_setaffinity(0, set(cpus))
            else:
                os.sched_setaffinity(0, available_cpus)

        # stdbuf injects libstdbuf.so via LD_PRELOAD. GNU stdbuf appends it
        # to the caller's LD_PRELOAD; uutils (Rust) stdbuf (Ubuntu 26.04)
        # overwrites it. Hide our LD_PRELOAD from stdbuf and sh, and have
        # sh put it back in front of libstdbuf.so before exec'ing the app.
        stdbuf_cmd = ["stdbuf", "-o0", "-e0"]
        ld_preload = env.pop("LD_PRELOAD", None)
        if ld_preload:
            stdbuf_cmd += [
                "/bin/sh",
                "-c",
                'export LD_PRELOAD="$1${LD_PRELOAD:+:$LD_PRELOAD}"; '
                'shift; exec "$@"',
                "sh",
                ld_preload,
            ]

        self.process = subprocess.Popen(
            stdbuf_cmd + self.args,
            shell=False,
            env=env,
            preexec_fn=_preexec,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.wait_for_enter()
        out, err = self.process.communicate()
        self.logger.debug("Finished running `{app}'".format(app=self.app_name))
        self.logger.info("Return code is `%s'" % self.process.returncode)
        self.logger.info(single_line_delim)
        self.logger.info(
            "Executable `{app}' wrote to stdout:".format(app=self.app_name)
        )
        self.logger.info(single_line_delim)
        self.logger.info(out.decode("utf-8"))
        self.logger.info(single_line_delim)
        self.logger.info(
            "Executable `{app}' wrote to stderr:".format(app=self.app_name)
        )
        self.logger.info(single_line_delim)
        self.logger.info(err.decode("utf-8"))
        self.logger.info(single_line_delim)
        self.result = self.process.returncode


if __name__ == "__main__":
    pass
