#!/usr/bin/env python3

import sys
import os
import unittest
import importlib
from typing import Callable


def discover_tests(
    directory: str,
    callback: Callable[[str, type[unittest.TestCase], str], None],
    *,
    predicate: Callable[[type[unittest.TestCase], str], bool] | None = None,
) -> None:
    """Discover test methods accepted by an optional class/method predicate."""
    do_insert = True
    for _f in os.listdir(directory):
        f = "%s/%s" % (directory, _f)
        if os.path.isdir(f):
            if not _f.startswith("hs-test"):
                discover_tests(f, callback, predicate=predicate)
            continue
        if not os.path.isfile(f):
            continue
        if do_insert:
            sys.path.insert(0, directory)
            do_insert = False
        if not _f.startswith("test_") or not _f.endswith(".py"):
            continue
        name = "".join(f.split("/")[-1].split(".")[:-1])
        module = importlib.import_module(name)
        for name, cls in module.__dict__.items():
            if not isinstance(cls, type):
                continue
            if not issubclass(cls, unittest.TestCase):
                continue
            if (
                name == "VppTestCase"
                or name == "VppAsfTestCase"
                or name.startswith("Template")
            ):
                continue
            for method in dir(cls):
                if not callable(getattr(cls, method)):
                    continue
                if method.startswith("test_"):
                    if predicate is not None and not predicate(cls, method):
                        continue
                    callback(_f, cls, method)


def print_callback(file_name, cls, method):
    print("%s.%s.%s" % (file_name, cls.__name__, method))
