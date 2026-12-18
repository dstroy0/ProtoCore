#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for doxygen_config_filter, the Doxygen input filter of the configuration headers.
#
#   Usage:  python tools/ci_tooling/build/test_doxygen_config_filter.py
#
# Each test writes a small header under build/test_doxygen_config_filter/ and reads the bytes that the filter writes.

import io
import os
import runpy
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import doxygen_config_filter as dcf

WORK = os.path.join(ROOT, "build", "test_doxygen_config_filter")


def header(name, data):
    path = os.path.join(WORK, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def filtered(call):
    """Runs call with a stdout that keeps its bytes, and gives the result and the bytes."""
    kept = io.BytesIO()
    wrapper = io.TextIOWrapper(kept, encoding="utf-8")
    old = sys.stdout
    sys.stdout = wrapper
    try:
        result = call()
    finally:
        sys.stdout = old
        wrapper.flush()
        data = kept.getvalue()
        wrapper.detach()
    return result, data


class TheFilter(unittest.TestCase):
    def test_each_enable_guard_becomes_if_1_and_other_lines_stay(self):
        path = header(
            "plain.h",
            b"#ifndef PROTOCORE_ENABLE_SSH\n  #  ifndef PROTOCORE_ENABLE_TLS  \n#ifndef OTHER\n#define X 1\n",
        )
        result, data = filtered(lambda: dcf.main([path]))
        self.assertEqual(result, 0)
        self.assertEqual(data, b"#if 1\n  #  if 1\n#ifndef OTHER\n#define X 1\n")

    def test_a_crlf_file_keeps_its_line_ends(self):
        path = header("crlf.h", b"#ifndef PROTOCORE_ENABLE_SSH\r\n#endif\r\n")
        _, data = filtered(lambda: dcf.main([path]))
        self.assertEqual(data, b"#if 1\r\n#endif\r\n")

    def test_the_script_runs_as_a_program(self):
        path = header("main.h", b"#ifndef PROTOCORE_ENABLE_SNMP\n")
        old_argv = sys.argv
        sys.argv = ["doxygen_config_filter.py", path]
        try:
            with self.assertRaises(SystemExit) as stop:
                filtered(lambda: runpy.run_path(os.path.join(HERE, "doxygen_config_filter.py"), run_name="__main__"))
        finally:
            sys.argv = old_argv
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
