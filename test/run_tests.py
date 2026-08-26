#!/usr/bin/env python3

import sys
import shutil
import logging
import os
import json
import fnmatch
import unittest
import time
import threading
import traceback
import signal
import re
import warnings
import multiprocessing
from multiprocessing import Process, Pipe, get_context
from multiprocessing.queues import Queue
from multiprocessing.managers import BaseManager
from config import (
    config,
    num_cpus,
    num_physical_cpus,
    physical_cores,
    max_vpp_cores,
)
from vpp_papi import VPPApiJSONFiles
from asfframework import (
    VppTestRunner,
    VppTestResult,
    get_testcase_doc_name,
    get_test_description,
    get_failed_testcase_linkname,
    get_testcase_dirname,
    is_extended_test,
)
from framework import VppTestCase
from test_result_code import TestResultCode
from debug import spawn_gdb, log_core_backtrace
from log import (
    get_parallel_logger,
    double_line_delim,
    RED,
    YELLOW,
    GREEN,
    colorize,
    single_line_delim,
)
from discover_tests import (
    discover_tests,
    parameterized_family_names,
    parameterized_variant_pattern,
)
import sanity_run_vpp
from subprocess import check_output, CalledProcessError
from util import (
    check_core_dir,
    check_core_path,
    extract_coredumpctl_core,
    get_core_path,
    is_core_present,
    is_recent_core,
    set_ci_core_pattern,
    uses_coredumpctl,
)

try:
    from cryptography.utils import CryptographyDeprecationWarning
except ImportError:
    CryptographyDeprecationWarning = None

if CryptographyDeprecationWarning:
    warnings.filterwarnings(
        "ignore",
        category=CryptographyDeprecationWarning,
        module=r"scapy\.layers\.ipsec",
    )

# timeout which controls how long the child has to finish after seeing
# a core dump in test temporary directory. If this is exceeded, parent assumes
# that child process is stuck (e.g. waiting for event from vpp) and kill
# the child
core_timeout = 3

# Per-suite wall-times persisted across runs so the longest suites can be
# scheduled first. Kept in the tmp dir - missing or stale data only makes
# the schedule less optimal, never wrong.
test_timings_file = os.path.join(config.tmp_dir, "vpp_test_timings.json")
test_timings = {}


class StreamQueue(Queue):
    def write(self, msg):
        self.put(msg)

    def flush(self):
        sys.__stdout__.flush()
        sys.__stderr__.flush()

    def fileno(self):
        return self._writer.fileno()


class StreamQueueManager(BaseManager):
    pass


StreamQueueManager.register("StreamQueue", StreamQueue)


class TestResult(dict):
    def __init__(self, testcase_suite, testcases_by_id=None):
        super(TestResult, self).__init__()
        for trc in list(TestResultCode):
            self[trc] = []
        self.crashed = False
        # set when the suite was asked to wind down early under FAILFAST
        self.cut_short = False
        self.testcase_suite = testcase_suite
        self.testcases = [testcase for testcase in testcase_suite]
        self.testcases_by_id = testcases_by_id

    def was_successful(self):
        return (
            0
            == len(self[TestResultCode.FAIL])
            == len(self[TestResultCode.ERROR])
            == len(self[TestResultCode.UNEXPECTED_PASS])
            and len(self[TestResultCode.PASS])
            + len(self[TestResultCode.SKIP])
            + len(self[TestResultCode.SKIP_CPU_SHORTAGE])
            + len(self[TestResultCode.EXPECTED_FAIL])
            == self.testcase_suite.countTestCases()
        )

    def no_tests_run(self):
        return 0 == len(self[TestResultCode.TEST_RUN])

    def process_result(self, test_id, result):
        if test_id is None:
            if self.testcases:
                testcase_class = unittest.util.strclass(self.testcases[0].__class__)
                test_id = f"setUpClass ({testcase_class})"
            else:
                test_id = "unknown test"
        self[result].append(test_id)

    def suite_from_failed(self):
        rerun_ids = set([])
        for testcase in self.testcase_suite:
            tc_id = testcase.id()
            if (
                tc_id
                not in self[TestResultCode.PASS]
                + self[TestResultCode.SKIP]
                + self[TestResultCode.SKIP_CPU_SHORTAGE]
                + self[TestResultCode.EXPECTED_FAIL]
            ):
                rerun_ids.add(tc_id)
        if rerun_ids:
            return suite_from_failed(self.testcase_suite, rerun_ids)

    def get_testcase_names(self, test_id):
        # could be tearDownClass (test_ipsec_esp.TestIpsecEsp1)
        setup_teardown_match = re.match(
            r"((tearDownClass)|(setUpClass)) \((.+\..+)\)", test_id
        )
        if setup_teardown_match:
            test_name, _, _, testcase_name = setup_teardown_match.groups()
            if len(testcase_name.split(".")) == 2:
                for key in self.testcases_by_id.keys():
                    if key.startswith(testcase_name):
                        testcase_name = key
                        break
            testcase_name = self._get_testcase_doc_name(testcase_name)
        else:
            test_name = self._get_test_description(test_id)
            testcase_name = self._get_testcase_doc_name(test_id)

        return testcase_name, test_name

    def _get_test_description(self, test_id):
        if test_id in self.testcases_by_id:
            desc = get_test_description(descriptions, self.testcases_by_id[test_id])
        else:
            desc = test_id
        return desc

    def _get_testcase_doc_name(self, test_id):
        if test_id in self.testcases_by_id:
            doc_name = get_testcase_doc_name(self.testcases_by_id[test_id])
        else:
            doc_name = test_id
        return doc_name


def test_runner_wrapper(
    suite,
    keep_alive_pipe,
    stdouterr_queue,
    finished_pipe,
    result_pipe,
    logger,
    descriptions,
):
    sys.stdout = stdouterr_queue
    sys.stderr = stdouterr_queue
    # A worker is forked from the controller, so it can inherit result state
    # established by the optional sanity preflight.  This suite has not set
    # up a testcase yet; in particular, a class-level skip or a setup-class
    # failure must not be attributed to the preflight testcase.
    VppTestResult.current_test_case_info = None
    if logger.handlers:
        VppTestCase.parallel_handler = logger.handlers[0]
    else:
        VppTestCase.parallel_handler = get_parallel_logger(stdouterr_queue).handlers[0]
    result = VppTestRunner(
        keep_alive_pipe=keep_alive_pipe,
        descriptions=descriptions,
        verbosity=config.verbose,
        result_pipe=result_pipe,
        failfast=config.failfast,
        print_summary=False,
    ).run(suite)
    finished_pipe.send(result.wasSuccessful())
    finished_pipe.close()
    keep_alive_pipe.close()


class TestCaseWrapper(object):
    def __init__(self, testcase_suite, manager):
        self.keep_alive_parent_end, self.keep_alive_child_end = Pipe(duplex=False)
        self.finished_parent_end, self.finished_child_end = Pipe(duplex=False)
        self.result_parent_end, self.result_child_end = Pipe(duplex=False)
        self.testcase_suite = testcase_suite
        self.stdouterr_queue = manager.StreamQueue(ctx=get_context())
        self.logger = get_parallel_logger(self.stdouterr_queue)
        self.child = Process(
            target=test_runner_wrapper,
            args=(
                testcase_suite,
                self.keep_alive_child_end,
                self.stdouterr_queue,
                self.finished_child_end,
                self.result_child_end,
                self.logger,
                descriptions,
            ),
        )
        self.started_ns = time.monotonic_ns()
        self.child.start()
        self.start_time = time.time()
        self.last_test_temp_dir = None
        self.last_test_vpp_binary = None
        self._last_test = None
        self.last_test_id = None
        self.vpp_pid = None
        self.last_heard = time.time()
        self.core_detected_at = None
        self.testcases_by_id = {}
        self.testclasess_with_core = {}
        for testcase in self.testcase_suite:
            self.testcases_by_id[testcase.id()] = testcase
        self.result = TestResult(testcase_suite, self.testcases_by_id)

    @property
    def last_test(self):
        return self._last_test

    @last_test.setter
    def last_test(self, test_id):
        self.last_test_id = test_id
        if test_id in self.testcases_by_id:
            testcase = self.testcases_by_id[test_id]
            self._last_test = testcase.shortDescription()
            if not self._last_test:
                self._last_test = str(testcase)
        else:
            self._last_test = test_id

    def add_testclass_with_core(self):
        if self.last_test_id in self.testcases_by_id:
            test = self.testcases_by_id[self.last_test_id]
            class_name = unittest.util.strclass(test.__class__)
            test_name = "'{}' ({})".format(
                get_test_description(descriptions, test), self.last_test_id
            )
        else:
            test_name = self.last_test_id
            class_name = re.match(
                r"((tearDownClass)|(setUpClass)) " r"\((.+\..+)\)", test_name
            ).groups()[3]
        if class_name not in self.testclasess_with_core:
            self.testclasess_with_core[class_name] = (
                test_name,
                self.last_test_vpp_binary,
                self.last_test_temp_dir,
                self.vpp_pid,
            )

    def close_pipes(self):
        self.keep_alive_child_end.close()
        self.finished_child_end.close()
        self.result_child_end.close()
        self.keep_alive_parent_end.close()
        self.finished_parent_end.close()
        self.result_parent_end.close()

    def was_successful(self):
        return self.result.was_successful()

    @property
    def cores_used(self):
        return self.testcase_suite.cores_used

    def get_assigned_cores(self):
        return self.testcase_suite.get_assigned_cores()


def stdouterr_reader_wrapper(
    unread_testcases, finished_unread_testcases, read_testcases
):
    read_testcase = None
    while read_testcases.is_set() or unread_testcases:
        if finished_unread_testcases:
            read_testcase = finished_unread_testcases.pop()
            unread_testcases.remove(read_testcase)
        elif unread_testcases:
            read_testcase = unread_testcases.pop()
        if read_testcase:
            data = ""
            while data is not None:
                sys.stdout.write(data)
                data = read_testcase.stdouterr_queue.get()

            read_testcase.stdouterr_queue.close()
            finished_unread_testcases.discard(read_testcase)
            read_testcase = None


def handle_failed_suite(logger, last_test_temp_dir, vpp_pid, vpp_binary):
    # Mirror everything we log here into the per-test log.txt so the failed
    # suite directory contains the full post-mortem (symlink note, core
    # location, decoded backtrace) without requiring the controller stdout.
    tee_handler = None
    if last_test_temp_dir:
        if config.log_dir is None:
            log_dir = last_test_temp_dir
        else:
            log_dir = os.path.join(
                config.log_dir, os.path.basename(os.path.normpath(last_test_temp_dir))
            )
        log_txt = os.path.join(log_dir, "log.txt")
        if os.path.isfile(log_txt):
            tee_handler = logging.FileHandler(log_txt)
            tee_handler.setFormatter(
                logging.Formatter("%(asctime)s,%(msecs)03d %(message)s", "%H:%M:%S")
            )
            logger.addHandler(tee_handler)
    try:
        _handle_failed_suite(logger, last_test_temp_dir, vpp_pid, vpp_binary)
    finally:
        if tee_handler is not None:
            logger.removeHandler(tee_handler)
            tee_handler.close()


def preserve_failed_attempt(failed_link, attempt):
    """Keep a failed suite directory before a retry reuses its name."""
    if not os.path.islink(failed_link):
        return

    failed_dir = os.path.realpath(failed_link)
    os.unlink(failed_link)
    if not os.path.isdir(failed_dir):
        return

    link_stem = failed_link.removesuffix("-FAILED")
    suffix = f"attempt-{attempt}"
    preserved_dir = f"{failed_dir}-{suffix}"
    preserved_link = f"{link_stem}-{suffix}-FAILED"
    serial = 2
    while os.path.lexists(preserved_dir) or os.path.lexists(preserved_link):
        suffix = f"attempt-{attempt}-{serial}"
        preserved_dir = f"{failed_dir}-{suffix}"
        preserved_link = f"{link_stem}-{suffix}-FAILED"
        serial += 1

    os.rename(failed_dir, preserved_dir)
    os.symlink(preserved_dir, preserved_link)
    print(
        "Preserved failed attempt artifacts: %s -> %s" % (preserved_link, preserved_dir)
    )


def _handle_failed_suite(logger, last_test_temp_dir, vpp_pid, vpp_binary):
    if last_test_temp_dir:
        # Need to create link in case of a timeout or core dump without failure
        lttd = os.path.basename(last_test_temp_dir)
        link_path = os.path.join(config.failed_dir, f"{lttd}-FAILED")
        if not os.path.exists(link_path):
            os.symlink(last_test_temp_dir, link_path)
        logger.error(
            "Symlink to failed testcase directory: %s -> %s" % (link_path, lttd)
        )

        # Report core existence. On systemd-coredump hosts the in-test
        # PollHook normally materializes core.<pid> already; this pulls it out
        # of systemd storage as a fallback for when the child died before it
        # could (so we still get a decoded backtrace post-mortem).
        if uses_coredumpctl() and not is_core_present(last_test_temp_dir, vpp_pid):
            # Single shot, no waiting: a suite reaches here for any failure
            # (including a clean FAILFAST winddown), so most of the time there
            # is no core and we must not stall polling systemd for one.
            extract_coredumpctl_core(logger, last_test_temp_dir, vpp_pid, wait=False)
        core_path = get_core_path(last_test_temp_dir, vpp_pid)
        if is_recent_core(core_path):
            logger.error("VPP core-file found: %s!" % core_path)
            check_core_path(logger, core_path)
            logger.debug("Running 'file %s':" % core_path)
            try:
                info = check_output(["file", core_path])
                logger.debug(info)
            except CalledProcessError as e:
                logger.error(
                    "Subprocess returned with return code "
                    "while running `file' utility on core-file "
                    "returned: "
                    "rc=%s",
                    e.returncode,
                )
            except OSError as e:
                logger.error(
                    "Subprocess returned with OS error while "
                    "running 'file' utility "
                    "on core-file: "
                    "(%s) %s",
                    e.errno,
                    e.strerror,
                )
            except Exception as e:
                logger.exception("Unexpected error running `file' utility on core-file")
            logger.error(f"gdb {vpp_binary} {core_path}")
            log_core_backtrace(logger, vpp_binary, core_path)

    if vpp_pid:
        # Copy api post mortem
        api_post_mortem_path = "/tmp/api_post_mortem.%d" % vpp_pid
        if os.path.isfile(api_post_mortem_path):
            logger.error(
                "Copying api_post_mortem.%d to %s" % (vpp_pid, last_test_temp_dir)
            )
            shutil.copy2(api_post_mortem_path, last_test_temp_dir)


def check_and_handle_core(
    vpp_binary: str, tempdir: str, core_crash_test: str, vpp_pid: int | None = None
) -> None:
    core_path = get_core_path(tempdir, vpp_pid)
    if is_recent_core(core_path):
        if debug_core:
            print(
                "VPP core detected in %s. Last test running was %s"
                % (tempdir, core_crash_test)
            )
            print(single_line_delim)
            spawn_gdb(vpp_binary, core_path)
            print(single_line_delim)
        elif config.compress_core:
            print("Compressing core-file `%s'" % core_path)
            os.system("gzip %s" % core_path)


def handle_cores(failed_testcases):
    for failed_testcase in failed_testcases:
        tcs_with_core = failed_testcase.testclasess_with_core
        if tcs_with_core:
            for test, vpp_binary, tempdir, vpp_pid in tcs_with_core.values():
                check_and_handle_core(vpp_binary, tempdir, test, vpp_pid)


def get_suite_key(testcase_suite):
    """Stable identity of a test suite for timing lookups: module.class."""
    tc = testcase_suite._tests[0]
    return f"{tc.__class__.__module__}.{tc.__class__.__name__}"


def load_test_timings():
    """Load persisted per-suite wall-times; empty dict if unavailable."""
    try:
        with open(test_timings_file) as f:
            return {k: float(v) for k, v in json.load(f).items()}
    except (OSError, ValueError, AttributeError):
        return {}


def save_test_timings(timings):
    """Persist per-suite wall-times atomically; failure is non-fatal."""
    try:
        tmp = f"{test_timings_file}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            json.dump(timings, f, indent=0, sort_keys=True)
        os.replace(tmp, test_timings_file)
    except OSError:
        pass


def record_suite_timing(wrapped_testcase_suite):
    """Update a finished suite's timing estimate (averaged with the old value)."""
    key = get_suite_key(wrapped_testcase_suite.testcase_suite)
    elapsed = time.time() - wrapped_testcase_suite.start_time
    old = test_timings.get(key)
    test_timings[key] = elapsed if old is None else 0.5 * old + 0.5 * elapsed


def request_graceful_stop(running_wrapped_testcase_suites):
    """Ask each still-running suite to stop after its current test (FAILFAST)."""
    for wrapped_testcase_suite in running_wrapped_testcase_suites:
        wrapped_testcase_suite.result.cut_short = True
        try:
            os.kill(wrapped_testcase_suite.child.pid, signal.SIGUSR1)
        except OSError:
            # already gone
            pass


def process_finished_testsuite(
    wrapped_testcase_suite,
    finished_testcase_suites,
    failed_wrapped_testcases,
    results,
    cut_short=False,
):
    results.append(wrapped_testcase_suite.result)
    finished_testcase_suites.add(wrapped_testcase_suite)
    # Record timings only for clean, complete runs - a failure or a FAILFAST
    # wind-down can cut a suite short, which would skew its estimate for the
    # next run.
    if wrapped_testcase_suite.was_successful() and not cut_short:
        record_suite_timing(wrapped_testcase_suite)
    stop_run = False
    if config.failfast and not wrapped_testcase_suite.was_successful():
        stop_run = True

    if not wrapped_testcase_suite.was_successful():
        failed_wrapped_testcases.add(wrapped_testcase_suite)
        handle_failed_suite(
            wrapped_testcase_suite.logger,
            wrapped_testcase_suite.last_test_temp_dir,
            wrapped_testcase_suite.vpp_pid,
            wrapped_testcase_suite.last_test_vpp_binary,
        )

    return stop_run


def run_forked(testcase_suites, attempt):
    # Schedule the longest-running suites first so the long pole starts
    # early. Suites with no recorded wall-time - new ones, or a missing
    # timings file - are treated as long too, and ties fall back to
    # widest-first ordering so a wide suite is not left stuck behind
    # narrow ones.
    unknown_cost = max(test_timings.values(), default=0)

    def suite_sort_key(suite):
        cost = test_timings.get(get_suite_key(suite), unknown_cost)
        return (cost, suite.cores_used)

    testcase_suites = sorted(testcase_suites, key=suite_sort_key, reverse=True)

    wrapped_testcase_suites = set()
    solo_testcase_suites = []

    # suites are unhashable, need to use list
    results = []
    unread_testcases = set()
    finished_unread_testcases = set()
    manager = StreamQueueManager()
    manager.start()
    tests_running = 0
    free_cores = list(physical_cores)

    def on_suite_start(tc):
        nonlocal tests_running
        nonlocal free_cores
        tests_running = tests_running + 1

    def on_suite_finish(tc):
        nonlocal tests_running
        nonlocal free_cores
        tests_running = tests_running - 1
        assert tests_running >= 0
        free_cores.extend(tc.get_assigned_cores())

    def run_suite(suite):
        nonlocal manager
        nonlocal wrapped_testcase_suites
        nonlocal unread_testcases
        nonlocal free_cores
        suite.assign_cores(free_cores[: suite.cores_used])
        free_cores = free_cores[suite.cores_used :]
        wrapper = TestCaseWrapper(suite, manager)
        wrapped_testcase_suites.add(wrapper)
        unread_testcases.add(wrapper)
        on_suite_start(suite)

    def can_run_suite(suite):
        return tests_running < max_concurrent_tests and (
            suite.cores_used <= len(free_cores) or suite.cores_used > max_vpp_cores
        )

    def schedule_suites():
        # Start every pending suite that currently fits. The whole queue is
        # scanned - not just its head - so that a suite which is too wide to
        # run right now does not block narrower suites queued behind it.
        i = 0
        while i < len(testcase_suites):
            a_suite = testcase_suites[i]
            if a_suite.is_tagged_run_solo:
                testcase_suites.pop(i)
                solo_testcase_suites.append(a_suite)
                continue
            if not free_cores or tests_running >= max_concurrent_tests:
                break
            if can_run_suite(a_suite):
                testcase_suites.pop(i)
                run_suite(a_suite)
                continue
            i += 1
        # a run-solo suite may only start when nothing else is running
        if tests_running == 0 and solo_testcase_suites:
            run_suite(solo_testcase_suites.pop(0))

    schedule_suites()

    read_from_testcases = threading.Event()
    read_from_testcases.set()
    stdouterr_thread = threading.Thread(
        target=stdouterr_reader_wrapper,
        args=(unread_testcases, finished_unread_testcases, read_from_testcases),
    )
    stdouterr_thread.start()

    failed_wrapped_testcases = set()
    stop_run = False
    stop_signalled = False

    try:
        while wrapped_testcase_suites or testcase_suites:
            finished_testcase_suites = set()
            for wrapped_testcase_suite in wrapped_testcase_suites:
                while wrapped_testcase_suite.result_parent_end.poll():
                    wrapped_testcase_suite.result.process_result(
                        *wrapped_testcase_suite.result_parent_end.recv()
                    )
                    wrapped_testcase_suite.last_heard = time.time()

                while wrapped_testcase_suite.keep_alive_parent_end.poll():
                    (
                        wrapped_testcase_suite.last_test,
                        wrapped_testcase_suite.last_test_vpp_binary,
                        wrapped_testcase_suite.last_test_temp_dir,
                        wrapped_testcase_suite.vpp_pid,
                    ) = wrapped_testcase_suite.keep_alive_parent_end.recv()
                    wrapped_testcase_suite.last_heard = time.time()

                if wrapped_testcase_suite.finished_parent_end.poll():
                    wrapped_testcase_suite.finished_parent_end.recv()
                    wrapped_testcase_suite.last_heard = time.time()
                    stop_run = (
                        process_finished_testsuite(
                            wrapped_testcase_suite,
                            finished_testcase_suites,
                            failed_wrapped_testcases,
                            results,
                            cut_short=stop_run,
                        )
                        or stop_run
                    )
                    continue

                fail = False
                if wrapped_testcase_suite.last_heard + config.timeout < time.time():
                    fail = True
                    wrapped_testcase_suite.logger.critical(
                        "Child test runner process timed out "
                        "(last test running was `%s' in `%s')!"
                        % (
                            wrapped_testcase_suite.last_test,
                            wrapped_testcase_suite.last_test_temp_dir,
                        )
                    )
                    child_pid = wrapped_testcase_suite.child.pid
                    stack_dump_label = "timed-out child process %d, last test: %s" % (
                        child_pid,
                        wrapped_testcase_suite.last_test,
                    )
                    print(
                        "%s\nBEGIN PYTHON STACK DUMP: %s\n%s"
                        % (single_line_delim, stack_dump_label, single_line_delim),
                        file=sys.__stderr__,
                        flush=True,
                    )
                    try:
                        os.kill(child_pid, signal.SIGUSR2)
                    except OSError as exc:
                        wrapped_testcase_suite.logger.error(
                            "Failed to request Python stack dump from child "
                            "process %d: %s",
                            child_pid,
                            exc,
                        )
                    else:
                        wrapped_testcase_suite.logger.critical(
                            "Requested Python stack dump from timed-out child "
                            "process %d" % child_pid
                        )
                        # Give faulthandler a brief opportunity to write the
                        # traceback before terminate() delivers SIGTERM.
                        time.sleep(0.1)
                    print(
                        "%s\nEND PYTHON STACK DUMP: %s\n%s"
                        % (single_line_delim, stack_dump_label, single_line_delim),
                        file=sys.__stderr__,
                        flush=True,
                    )
                elif not wrapped_testcase_suite.child.is_alive():
                    fail = True
                    wrapped_testcase_suite.logger.critical(
                        "Child test runner process unexpectedly died "
                        "(last test running was `%s' in `%s')!"
                        % (
                            wrapped_testcase_suite.last_test,
                            wrapped_testcase_suite.last_test_temp_dir,
                        )
                    )
                elif (
                    wrapped_testcase_suite.last_test_temp_dir
                    and wrapped_testcase_suite.last_test_vpp_binary
                ):
                    if is_core_present(
                        wrapped_testcase_suite.last_test_temp_dir,
                        wrapped_testcase_suite.vpp_pid,
                    ):
                        wrapped_testcase_suite.add_testclass_with_core()
                        if wrapped_testcase_suite.core_detected_at is None:
                            wrapped_testcase_suite.core_detected_at = time.time()
                        elif (
                            wrapped_testcase_suite.core_detected_at + core_timeout
                            < time.time()
                        ):
                            wrapped_testcase_suite.logger.critical(
                                "Child test runner process unresponsive and "
                                "core-file exists in test temporary directory "
                                "(last test running was `%s' in `%s')!"
                                % (
                                    wrapped_testcase_suite.last_test,
                                    wrapped_testcase_suite.last_test_temp_dir,
                                )
                            )
                            fail = True

                if fail:
                    wrapped_testcase_suite.child.terminate()
                    try:
                        # terminating the child process tends to leave orphan
                        # VPP process around
                        if wrapped_testcase_suite.vpp_pid:
                            os.kill(wrapped_testcase_suite.vpp_pid, signal.SIGTERM)
                    except OSError:
                        # already dead
                        pass
                    wrapped_testcase_suite.result.crashed = True
                    wrapped_testcase_suite.result.process_result(
                        wrapped_testcase_suite.last_test_id, TestResultCode.ERROR
                    )
                    stop_run = (
                        process_finished_testsuite(
                            wrapped_testcase_suite,
                            finished_testcase_suites,
                            failed_wrapped_testcases,
                            results,
                            cut_short=stop_run,
                        )
                        or stop_run
                    )

            # FAILFAST: a suite just failed - ask the suites still running in
            # parallel to wind down after their current test, rather than
            # letting them run to completion (or killing them mid-test).
            if stop_run and not stop_signalled:
                stop_signalled = True
                running = wrapped_testcase_suites - finished_testcase_suites
                if running:
                    print(
                        "FAILFAST: a test suite failed - asking %d running "
                        "suite(s) to stop after their current test" % len(running)
                    )
                    request_graceful_stop(running)

            for finished_testcase in finished_testcase_suites:
                # Somewhat surprisingly, the join below may
                # timeout, even if client signaled that
                # it finished - so we terminate it and join it.
                join_start = time.time()
                finished_testcase.child.join(test_finished_join_timeout)
                join_end = time.time()
                if join_end - join_start >= test_finished_join_timeout:
                    finished_testcase.logger.error(
                        "Timeout joining finished test: %s (pid %d)"
                        % (finished_testcase.last_test, finished_testcase.child.pid)
                    )
                    finished_testcase.child.terminate()
                    time.sleep(0.1)
                    if not finished_testcase.child.is_alive():
                        finished_testcase.child.join(1.0)
                finished_testcase.close_pipes()
                wrapped_testcase_suites.remove(finished_testcase)
                finished_unread_testcases.add(finished_testcase)
                finished_testcase.stdouterr_queue.put(None)
                on_suite_finish(finished_testcase)
                # Use the controller's timestamps. Child output is buffered
                # and can reach the log long after the suite ran.
                timing = {
                    "suite": get_suite_key(finished_testcase.testcase_suite),
                    "attempt": attempt,
                    "started_ns": finished_testcase.started_ns,
                    "finished_ns": time.monotonic_ns(),
                    "success": finished_testcase.was_successful(),
                    "cut_short": finished_testcase.result.cut_short,
                }
                print(f"TEST SUITE TIMING: {json.dumps(timing)}", file=sys.__stderr__)
                if stop_run:
                    while testcase_suites:
                        results.append(TestResult(testcase_suites.pop(0)))

            # Top up the pool with every suite that now fits - not just one
            # per finished suite - so that freed CPUs do not sit idle.
            if not stop_run:
                schedule_suites()
            time.sleep(0.1)
    except Exception:
        for wrapped_testcase_suite in wrapped_testcase_suites:
            wrapped_testcase_suite.child.terminate()
            wrapped_testcase_suite.stdouterr_queue.put(None)
        raise
    finally:
        read_from_testcases.clear()
        stdouterr_thread.join(config.timeout)
        manager.shutdown()

    handle_cores(failed_wrapped_testcases)
    return results


class TestSuiteWrapper(unittest.TestSuite):
    cores_used = 0

    def __init__(self):
        return super().__init__()

    def addTest(self, test):
        self.cores_used = max(self.cores_used, test.get_cores_required())
        super().addTest(test)

    def assign_cores(self, cores):
        self.cores = cores

    def _handleClassSetUp(self, test, result):
        if not test.__class__.skipped_due_to_cpu_lack:
            test.assign_cores(self.cores)
        super()._handleClassSetUp(test, result)

    def get_assigned_cores(self):
        return self.cores


class SplitToSuitesCallback:
    def __init__(self, filter_callback):
        self.suites = {}
        self.suite_name = "default"
        self.filter_callback = filter_callback
        self.filtered = TestSuiteWrapper()

    def __call__(self, file_name, cls, method):
        test_method = cls(method)
        if self.filter_callback(file_name, cls.__name__, method):
            self.suite_name = file_name + cls.__name__
            if self.suite_name not in self.suites:
                self.suites[self.suite_name] = TestSuiteWrapper()
                self.suites[self.suite_name].is_tagged_run_solo = False
            self.suites[self.suite_name].addTest(test_method)
            if test_method.is_tagged_run_solo():
                self.suites[self.suite_name].is_tagged_run_solo = True

        else:
            self.filtered.addTest(test_method)


def parse_test_filter(test_filter):
    f = test_filter
    filter_file_name = None
    filter_class_name = None
    filter_func_name = None
    if f:
        if "." in f:
            parts = f.split(".")
            if len(parts) > 3:
                raise Exception(f"Invalid test filter: {test_filter}")
            if len(parts) > 2:
                if parts[2] not in ("*", ""):
                    filter_func_name = parts[2]
            if parts[1] not in ("*", ""):
                filter_class_name = parts[1]
            if parts[0] not in ("*", ""):
                if parts[0].startswith("test_"):
                    filter_file_name = parts[0]
                else:
                    filter_file_name = "test_%s" % parts[0]
        else:
            if f.startswith("test_"):
                filter_file_name = f
            else:
                filter_file_name = "test_%s" % f
    if filter_file_name:
        filter_file_name = "%s.py" % filter_file_name
    return filter_file_name, filter_class_name, filter_func_name


def filter_tests(tests, filter_cb):
    result = TestSuiteWrapper()
    for t in tests:
        if isinstance(t, unittest.suite.TestSuite):
            # this is a bunch of tests, recursively filter...
            x = filter_tests(t, filter_cb)
            if x.countTestCases() > 0:
                result.addTest(x)
        elif isinstance(t, unittest.TestCase):
            # this is a single test
            parts = t.id().split(".")
            # t.id() for common cases like this:
            # test_classifier.TestClassifier.test_acl_ip
            # apply filtering only if it is so
            if len(parts) == 3:
                if not filter_cb(parts[0], parts[1], parts[2]):
                    continue
            result.addTest(t)
        else:
            # unexpected object, don't touch it
            result.addTest(t)
    return result


class FilterByTestOption:
    def __init__(self, filters, skip_filters):
        self.filters = filters
        self.skip_filters = skip_filters

    def __call__(self, file_name, class_name, func_name):
        def test_one(
            filter_file_name,
            filter_class_name,
            filter_func_name,
            file_name,
            class_name,
            func_name,
        ):
            if filter_file_name:
                fn_match = fnmatch.fnmatchcase(file_name, filter_file_name)
                if not fn_match:
                    return False
            if filter_class_name and not _class_name_matches(
                filter_class_name, file_name, class_name
            ):
                return False
            if filter_func_name and not fnmatch.fnmatchcase(
                func_name, filter_func_name
            ):
                return False
            return True

        for filter_file_name, filter_class_name, filter_func_name in self.filters:
            if test_one(
                filter_file_name,
                filter_class_name,
                filter_func_name,
                file_name,
                class_name,
                func_name,
            ):
                for (
                    x_filter_file_name,
                    x_filter_class_name,
                    x_filter_func_name,
                ) in self.skip_filters:
                    if test_one(
                        x_filter_file_name,
                        x_filter_class_name,
                        x_filter_func_name,
                        file_name,
                        class_name,
                        func_name,
                    ):
                        # If the test matches the excluded tests, do not run it
                        return False
                return True

        return False


class FilterByClassList:
    def __init__(self, classes_with_filenames):
        self.classes_with_filenames = classes_with_filenames

    def __call__(self, file_name, class_name, func_name):
        return ".".join([file_name, class_name]) in self.classes_with_filenames


# Characters that turn a filter selector into an fnmatch glob.  A selector
# without any of these matches a single literal name (exact); '*'/'' matches
# everything at that level (all); anything else globs (wildcard).
_GLOB_CHARS = set("*?[")


def _class_name_matches(filter_class_name, file_name, class_name):
    """Match a class filter selector against a test's file and class name.

    An exact (glob-free) selector also matches the variants
    parameterized.parameterized_class generates for the family (Foo
    matches Foo_0, Foo_1, Foo_0_ip4, ...), so filtering by the family
    name keeps selecting the whole family even though discovery skips
    the base class itself. The alias applies only when the test's file
    contains the family the selector names, so a family in one test
    file does not alias anything in another, and an unrelated Foo and
    Foo_256 name pair keeps its exact semantics. A variant-specific
    selector like Foo_0 still matches exactly that variant, since no
    class is named Foo_0_<digits> or Foo_0_ip4_<digits>.
    """
    if fnmatch.fnmatchcase(class_name, filter_class_name):
        return True
    if _GLOB_CHARS.intersection(filter_class_name):
        return False
    if (file_name, filter_class_name) not in parameterized_family_names:
        return False
    return bool(parameterized_variant_pattern(filter_class_name).fullmatch(class_name))


def _selector_kind(raw):
    """Classify one raw filter selector by its text."""
    if raw in ("", "*"):
        return "all"
    if any(c in _GLOB_CHARS for c in raw):
        return "wildcard"
    return "exact"


def _split_raw_selectors(sub_filter):
    """Split one sub-filter into its raw file/class/function selectors.

    Mirrors parse_test_filter()'s '.' split but keeps the user's text (no
    'test_' prefixing) for display, padding omitted trailing selectors with ''.
    """
    parts = sub_filter.split(".")
    parts += [""] * (3 - len(parts))
    return parts[0], parts[1], parts[2]


class _CollectAllCallback:
    """discover_tests callback recording every (file, class, func) it sees."""

    def __init__(self):
        self.tests = []

    def __call__(self, file_name, cls, method):
        self.tests.append((file_name, cls.__name__, method))


def list_filtered_tests(config):
    """Explain what config.filter selects, without building or running anything.

    Discovers the whole test universe (just imports the test modules), then
    shows, per sub-filter, how each file/class/function selector matches (exact
    / wildcard / all) and which concrete names it resolves to, followed by the
    list of selected tests.  Because discovery sees the *generated* names of
    parameterized tests (test_tcp -> test_tcp_0, class Foo -> Foo_0, ...), an
    exact selector that silently matches nothing becomes obvious here instead of
    after a full build+run.  Returns the number of matched tests.
    """
    filters = [parse_test_filter(f) for f in config.filter.split(",")]
    skip_filters = [parse_test_filter(f) for f in config.skip_filter.split(",")]
    skip_filters = [t for t in skip_filters if t != (None, None, None)]

    universe = _CollectAllCallback()
    predicate = is_extended_test if config.extended_only else None
    for d in config.test_src_dir:
        discover_tests(d, universe, predicate=predicate)
    all_tests = universe.tests

    combined = FilterByTestOption(filters, skip_filters)
    matched = [t for t in all_tests if combined(*t)]

    sub_filters = config.filter.split(",") if config.filter else [""]
    print("\n=== TEST filter explanation ===")
    print(
        f"expression: {config.filter or '(empty — matches everything)'!r}  "
        f"({len(sub_filters)} sub-filter(s); {len(all_tests)} tests discovered)\n"
    )

    for i, sub in enumerate(sub_filters, 1):
        triple = parse_test_filter(sub)
        one = FilterByTestOption([triple], skip_filters)
        sub_matched = [t for t in all_tests if one(*t)]
        raw = _split_raw_selectors(sub)
        # a class selector naming a discovered parameterized family also
        # matches the generated variants, so it is not just "exact". Look
        # at the files the file selector can reach: an exact name reaches
        # one file, a glob or an omitted selector reaches many.
        class_kind = _selector_kind(raw[1])
        if class_kind == "exact":
            reachable = parameterized_family_names
            if triple[0] is not None:
                reachable = {
                    (f, n)
                    for (f, n) in parameterized_family_names
                    if fnmatch.fnmatchcase(f, triple[0])
                }
            if any(n == triple[1] for (_, n) in reachable):
                class_kind = "family"
        levels = (
            (
                "file    ",
                raw[0],
                sorted({t[0] for t in sub_matched}),
                _selector_kind(raw[0]),
            ),
            ("class   ", raw[1], sorted({t[1] for t in sub_matched}), class_kind),
            (
                "function",
                raw[2],
                sorted({t[2] for t in sub_matched}),
                _selector_kind(raw[2]),
            ),
        )
        print(f"sub-filter {i}: {sub!r}")
        for label, sel, vals, kind in levels:
            shown = ", ".join(vals[:8]) + (" ..." if len(vals) > 8 else "")
            print(
                f"  {label} {sel or '(omitted)':<18} [{kind:<8}] "
                f"-> {len(vals):>3} matched: {shown}"
            )
        print()

    print(f"total: {len(matched)} test(s) selected out of {len(all_tests)}")
    if not matched:
        print(
            "\n*** 0 tests matched. If you targeted a parameterized test, its real\n"
            "    name carries an index suffix (test_tcp becomes test_tcp_0). Class\n"
            "    selectors also match the numbered variants of a family (Foo matches\n"
            "    Foo_0, Foo_1, ...), but function selectors do not, so add a trailing\n"
            "    '*': test_tcp*."
        )
        return 0

    tree = {}
    for f, c, m in matched:
        tree.setdefault(f, {}).setdefault(c, []).append(m)
    expand = len(matched) <= 50
    print("\nmatched tests:")
    for f in sorted(tree):
        print(f"  {f}")
        for c in sorted(tree[f]):
            funcs = sorted(tree[f][c])
            if expand:
                print(f"    {c}: {', '.join(funcs)}")
            else:
                print(f"    {c}: {len(funcs)} test(s)")
    return len(matched)


def suite_from_failed(suite, failed):
    failed = {x.rsplit(".", 1)[0] for x in failed}
    filter_cb = FilterByClassList(failed)
    suite = filter_tests(suite, filter_cb)
    return suite


class AllResults(dict):
    def __init__(self):
        super(AllResults, self).__init__()
        self.all_testcases = 0
        self.results_per_suite = []
        for trc in list(TestResultCode):
            self[trc] = 0
        self.rerun = []
        self.testsuites_no_tests_run = []
        self.testsuites_cut_short = []

    def add_results(self, result):
        self.results_per_suite.append(result)
        for trc in list(TestResultCode):
            self[trc] += len(result[trc])

    def add_result(self, result):
        retval = 0
        self.all_testcases += result.testcase_suite.countTestCases()
        self.add_results(result)

        if result.no_tests_run():
            self.testsuites_no_tests_run.append(result.testcase_suite)
            if result.crashed:
                retval = -1
            else:
                retval = 1
        elif not result.was_successful():
            retval = 1

        # a suite that ran some - but not all - of its tests because FAILFAST
        # asked it to wind down early
        if (
            result.cut_short
            and len(result[TestResultCode.TEST_RUN])
            < result.testcase_suite.countTestCases()
        ):
            self.testsuites_cut_short.append(result.testcase_suite)

        if retval != 0:
            self.rerun.append(result.testcase_suite)

        return retval

    def print_results(self, write_failed_file=True):
        print("")
        print(double_line_delim)
        print("TEST RESULTS:")

        def indent_results(lines):
            lines = list(filter(None, lines))
            maximum = max(lines, key=lambda x: x.index(":"))
            maximum = 4 + maximum.index(":")
            for l in lines:
                padding = " " * (maximum - l.index(":"))
                print(f"{padding}{l}")

        indent_results(
            [
                f"Scheduled tests: {self.all_testcases}",
                f"Executed tests: {self[TestResultCode.TEST_RUN]}",
                f"Passed tests: {colorize(self[TestResultCode.PASS], GREEN)}",
                (
                    f"Expected failures: {colorize(self[TestResultCode.EXPECTED_FAIL], GREEN)}"
                    if self[TestResultCode.EXPECTED_FAIL]
                    else None
                ),
                (
                    f"Skipped tests: {colorize(self[TestResultCode.SKIP], YELLOW)}"
                    if self[TestResultCode.SKIP]
                    else None
                ),
                (
                    f"Not Executed tests: {colorize(self.not_executed, RED)}"
                    if self.not_executed
                    else None
                ),
                (
                    f"Failures: {colorize(self[TestResultCode.FAIL], RED)}"
                    if self[TestResultCode.FAIL]
                    else None
                ),
                (
                    f"Unexpected passes: {colorize(self[TestResultCode.UNEXPECTED_PASS], RED)}"
                    if self[TestResultCode.UNEXPECTED_PASS]
                    else None
                ),
                (
                    f"Errors: {colorize(self[TestResultCode.ERROR], RED)}"
                    if self[TestResultCode.ERROR]
                    else None
                ),
                (
                    "Tests skipped due to lack of CPUS: "
                    f"{colorize(self[TestResultCode.SKIP_CPU_SHORTAGE], YELLOW)}"
                    if self[TestResultCode.SKIP_CPU_SHORTAGE]
                    else None
                ),
            ]
        )

        print_test_ids = []
        if self.all_failed > 0:
            print("FAILURES AND ERRORS IN TESTS:")
            for result in self.results_per_suite:
                old_testcase_name = None
                for tr_code, headline in (
                    (TestResultCode.FAIL, "FAILURE"),
                    (TestResultCode.ERROR, "ERROR"),
                    (TestResultCode.UNEXPECTED_PASS, "UNEXPECTED PASS"),
                ):
                    if not result[tr_code]:
                        continue

                    for failed_test_id in result[tr_code]:
                        new_testcase_name, test_name = result.get_testcase_names(
                            failed_test_id
                        )
                        if new_testcase_name != old_testcase_name:
                            print(
                                f"  Testcase name: {colorize(new_testcase_name, RED)}"
                            )
                            old_testcase_name = new_testcase_name
                        print(
                            f"    {headline}: {colorize(test_name, RED)} [{failed_test_id}]"
                        )
                        print_test_ids.append(failed_test_id)

        if print_test_ids and write_failed_file:
            with open(os.path.join(config.failed_dir, "failed_tests.txt"), "w") as f:
                print(",".join(print_test_ids), file=f)

        if self.testsuites_cut_short:
            print("TESTCASES CUT SHORT BY FAILFAST:")
            tc_classes = set()
            for testsuite in self.testsuites_cut_short:
                for testcase in testsuite:
                    tc_classes.add(get_testcase_doc_name(testcase))
            for tc_class in sorted(tc_classes):
                print("  {}".format(colorize(tc_class, YELLOW)))

        if self.testsuites_no_tests_run:
            print("TESTCASES WHERE NO TESTS WERE SUCCESSFULLY EXECUTED:")
            tc_classes = set()
            for testsuite in self.testsuites_no_tests_run:
                for testcase in testsuite:
                    tc_classes.add(get_testcase_doc_name(testcase))
            for tc_class in tc_classes:
                print("  {}".format(colorize(tc_class, RED)))

        if self[TestResultCode.SKIP_CPU_SHORTAGE]:
            print()
            print(
                colorize(
                    "     SOME TESTS WERE SKIPPED BECAUSE THERE ARE NOT"
                    " ENOUGH CPUS AVAILABLE",
                    YELLOW,
                )
            )
        print(double_line_delim)
        print("")

    @property
    def not_executed(self):
        return self.all_testcases - self[TestResultCode.TEST_RUN]

    @property
    def all_failed(self):
        return (
            self[TestResultCode.FAIL]
            + self[TestResultCode.ERROR]
            + self[TestResultCode.UNEXPECTED_PASS]
        )


def parse_results(results, write_failed_file=True):
    """
    Prints the number of scheduled, executed, not executed, passed, failed,
    errored and skipped tests and details about failed and errored tests.

    Also returns all suites where any test failed.

    :param results:
    :param write_failed_file: Whether to write the failed_tests file
    :return:
    """

    results_per_suite = AllResults()
    crashed = False
    failed = False
    for result in results:
        result_code = results_per_suite.add_result(result)
        if result_code == 1:
            failed = True
        elif result_code == -1:
            crashed = True

    results_per_suite.print_results(write_failed_file=write_failed_file)

    if crashed:
        return_code = -1
    elif failed:
        return_code = 1
    else:
        return_code = 0
    return return_code, results_per_suite.rerun


if __name__ == "__main__":
    # The test framework is built around fork semantics: worker processes
    # are forked from the controller, so they inherit its already-imported
    # modules and global state (scapy layer bindings, class monkey-patches,
    # preloaded VPP API tables), and RemoteClass shares a Pipe with its
    # child through fork rather than pickling.
    # Python 3.14 changed the default multiprocessing start method on Linux
    # from "fork" to "forkserver", which spawns fresh workers that lack that
    # inherited state and cannot receive a RemoteClass by pickling. Pin fork
    # so behavior is identical across Python versions.
    if "fork" in multiprocessing.get_all_start_methods():
        multiprocessing.set_start_method("fork", force=True)

    print(f"Config is: {config}")

    if config.list:
        # Dry-run: explain what --filter selects and exit, touching neither VPP
        # nor the API (discovery only imports the test modules).
        list_filtered_tests(config)
        sys.exit(0)

    if config.api_preload:
        VPPApiJSONFiles.load_api(apidir=config.extern_apidir + [config.vpp_install_dir])

    core_pattern_set, msg = set_ci_core_pattern()
    print(msg if core_pattern_set else f"core_pattern not set: {msg}")

    core_dir_warning = check_core_dir()
    if core_dir_warning:
        print(colorize(f"WARNING: {core_dir_warning}", YELLOW))

    if config.sanity:
        print("Running sanity test case.")
        try:
            rc = sanity_run_vpp.main()
            if rc != 0:
                sys.exit(rc)
        except Exception as e:
            print(traceback.format_exc())
            print("Couldn't run sanity test case.")
            sys.exit(-1)

    test_finished_join_timeout = 15

    debug_gdb = config.debug in ["gdb", "gdbserver", "attach"]
    debug_core = config.debug == "core"

    run_interactive = debug_gdb or config.step or config.force_foreground

    max_concurrent_tests = 0
    print(f"OS reports {num_cpus} available cpu(s).")

    test_jobs = config.jobs
    if test_jobs == "auto":
        if run_interactive:
            max_concurrent_tests = 1
            print("Interactive mode required, running tests consecutively.")
        else:
            max_concurrent_tests = num_physical_cpus
            print(
                f"Running at most {max_concurrent_tests} python test "
                "processes concurrently (one per physical core)."
            )
    else:
        max_concurrent_tests = test_jobs
        print(
            f"Running at most {max_concurrent_tests} python test processes "
            "concurrently as set by 'TEST_JOBS'."
        )

    print(f"Using at most {max_vpp_cores} physical cores for VPP threads.")

    if run_interactive and max_concurrent_tests > 1:
        raise NotImplementedError(
            "Running tests interactively (DEBUG is gdb[server] or ATTACH or "
            "STEP is set) in parallel (TEST_JOBS is more than 1) is not "
            "supported"
        )

    descriptions = True
    test_timings = load_test_timings()

    print("Running tests using custom test runner.")
    filters = [(parse_test_filter(f)) for f in config.filter.split(",")]
    skip_filters = [(parse_test_filter(f)) for f in config.skip_filter.split(",")]
    # Remove the (None, None, None) triplet that gets pushed by default
    skip_filters = [
        triplet for triplet in skip_filters if triplet != (None, None, None)
    ]

    print(
        "Selected filters: ",
        "|".join(
            f"file={filter_file}, class={filter_class}, function={filter_func}"
            for filter_file, filter_class, filter_func in filters
        ),
    )
    print(
        "Selected skip filters: ",
        "|".join(
            f"file={filter_file}, class={filter_class}, function={filter_func}"
            for filter_file, filter_class, filter_func in skip_filters
        ),
    )

    filter_cb = FilterByTestOption(filters, skip_filters)

    cb = SplitToSuitesCallback(filter_cb)
    predicate = is_extended_test if config.extended_only else None
    for d in config.test_src_dir:
        print("Adding tests from directory tree %s" % d)
        discover_tests(d, cb, predicate=predicate)

    # suites are not hashable, need to use list
    suites = []
    tests_amount = 0
    for testcase_suite in cb.suites.values():
        tests_amount += testcase_suite.countTestCases()
        if testcase_suite.cores_used > max_vpp_cores:
            # here we replace test functions with lambdas to just skip them
            # but we also replace setUp/tearDown functions to do nothing
            # so that the test can be "started" and "stopped", so that we can
            # still keep those prints (test description - SKIP), which are done
            # in stopTest() (for that to trigger, test function must run)
            for t in testcase_suite:
                for m in dir(t):
                    if m.startswith("test_"):
                        setattr(t, m, lambda: t.skipTest("not enough cpus"))
                setattr(t.__class__, "setUpClass", lambda: None)
                setattr(t.__class__, "tearDownClass", lambda: None)
                setattr(t, "setUp", lambda: None)
                setattr(t, "tearDown", lambda: None)
                t.__class__.skipped_due_to_cpu_lack = True
        suites.append(testcase_suite)

    print(
        "%s out of %s tests match specified filters"
        % (tests_amount, tests_amount + cb.filtered.countTestCases())
    )

    if not suites:
        if config.tolerate_no_test_match:
            print(
                "No tests matched the specified filter, exiting successfully "
                "because --tolerate-no-test-match is set."
            )
            sys.exit(0)
        print("No tests matched the specified filter, exiting with failure.")
        sys.exit(1)

    if config.extended_only:
        print("Running only extended tests")
    elif not config.extended:
        print("Not running extended tests (some tests will be skipped)")

    attempts = config.retries + 1
    if attempts > 1:
        print("Perform %s attempts to pass the suite..." % attempts)

    if run_interactive and suites:
        # don't fork if requiring interactive terminal
        print("Running tests in foreground in the current process")
        full_suite = unittest.TestSuite()
        free_cores = list(physical_cores)
        cpu_shortage = False
        for suite in suites:
            if suite.cores_used <= max_vpp_cores:
                # foreground suites run consecutively, so they all reuse the
                # same cores from the front of the pool.
                suite.assign_cores(free_cores[: suite.cores_used])
            else:
                suite.assign_cores([])
                cpu_shortage = True
        full_suite.addTests(suites)
        result = VppTestRunner(
            verbosity=config.verbose, failfast=config.failfast, print_summary=True
        ).run(full_suite)
        was_successful = result.wasSuccessful()
        if not was_successful:
            for test_case_info in result.failed_test_cases_info:
                handle_failed_suite(
                    test_case_info.logger,
                    test_case_info.tempdir,
                    test_case_info.vpp_pid,
                    config.vpp,
                )
                if test_case_info in result.core_crash_test_cases_info:
                    check_and_handle_core(
                        test_case_info.vpp_bin_path,
                        test_case_info.tempdir,
                        test_case_info.core_crash_test,
                        test_case_info.vpp_pid,
                    )

        if cpu_shortage:
            print()
            print(
                colorize(
                    "SOME TESTS WERE SKIPPED BECAUSE THERE ARE NOT"
                    " ENOUGH CPUS AVAILABLE",
                    YELLOW,
                )
            )
            print()
        sys.exit(not was_successful)
    else:
        print(
            "Running each VPPTestCase in a separate background process"
            f" with at most {max_concurrent_tests} parallel python test "
            "process(es)"
        )
        exit_code = 0
        while suites and attempts > 0:
            print("start")
            for suite in suites:
                failed_link = get_failed_testcase_linkname(
                    config.failed_dir,
                    f"{get_testcase_dirname(suite._tests[0].__class__.__name__)}",
                )
                preserve_failed_attempt(failed_link, config.retries + 1 - attempts)
            results = run_forked(suites, config.retries + 2 - attempts)
            # Don't write failed_tests file if there are more attempts remaining
            write_failed_file = attempts == 1
            exit_code, suites = parse_results(
                results, write_failed_file=write_failed_file
            )
            attempts -= 1
            if exit_code == 0:
                print("Test run was successful")
            else:
                print("%s attempt(s) left." % attempts)
            print("end")
        print("done, going to save timings")
        save_test_timings(test_timings)
        print("exit code %s" % exit_code)
        sys.exit(exit_code)
