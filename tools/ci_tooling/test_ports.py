#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for ports, the path of the ports in this tree.
#
#   Usage:  python tools/ci_tooling/test_ports.py

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling import ports  # noqa: E402


class ThePorts(unittest.TestCase):
    def test_a_port_is_a_port_in_each_form(self):
        self.assertTrue(ports.is_port("./src/ports/esp/esp_format.c"))
        self.assertTrue(ports.is_port("src\\ports\\esp\\esp_format.c"))
        self.assertFalse(ports.is_port("src/server/server.c"))

    def test_an_arduino_shim_is_a_port_outside_the_ports_directory(self):
        self.assertTrue(ports.is_shim("src/embed_types.h"))
        self.assertTrue(ports.is_port("src/embed_types.h"))
        self.assertTrue(ports.is_port(os.path.join(ROOT, "src", "memoria_operor", "memoria_operor.h")))
        self.assertFalse(ports.is_shim("src/protocore.h"))
        self.assertFalse(ports.is_port("src/protocore.h"))

    def test_a_path_that_names_no_file_is_not_a_shim(self):
        self.assertFalse(ports.is_shim("src/no_such_file.h"))
        self.assertFalse(ports.is_port("src/no_such_file.h"))

    def test_the_ports_directory_ends_with_a_slash_and_exists(self):
        self.assertTrue(ports.PORTS.endswith("/"))
        self.assertTrue(os.path.isdir(os.path.join(ROOT, ports.PORTS)))


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
