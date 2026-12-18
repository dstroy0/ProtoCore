#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for feature_budget and gen_hardware_ref.

Usage: python tools/ci_tooling/generate/test_budget_and_hardware_generators.py

Each test points a tool at files under build/test_budget_and_hardware_generators/. Stand-ins for
the taxonomy functions give the feature groups of the hardware table.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import feature_budget as fb
from tools.ci_tooling.generate import gen_hardware_ref as ghr
from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_budget_and_hardware_generators")


@contextlib.contextmanager
def patched(owner, **values):
    old = {name: getattr(owner, name) for name in values}
    for name, value in values.items():
        setattr(owner, name, value)
    try:
        yield
    finally:
        for name, value in old.items():
            setattr(owner, name, value)


@contextlib.contextmanager
def argv(*args):
    old = sys.argv
    sys.argv = ["tool", *args]
    try:
        yield
    finally:
        sys.argv = old


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args)
    return result, out.getvalue(), err.getvalue()


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def region_file(path, region):
    return put(path, "%s\nold\n%s\n" % (region.begin, region.end))


DEFAULT_LOG = "# feature\tflash\tram\nshort\t1\nBASELINE\t1000\t100\nA\t4000\t150\nBAD\tFAIL\t0\nODD\t5\tx\n"
MINIMAL_LOG = "BASELINE\t500\t50\nA\t600\t60\nB\t900\t90\n"


class TheBudgetLogs(unittest.TestCase):
    def test_parse_log_skips_each_kind_of_bad_row(self):
        log = put(os.path.join(fresh("parse"), "default.log"), DEFAULT_LOG)
        self.assertEqual(((1000, 100), {"A": (4000, 150)}), fb.parse_log(log))

    def test_collect_takes_the_delta_in_each_context(self):
        where = fresh("collect")
        default = put(os.path.join(where, "default.log"), DEFAULT_LOG)
        minimal = put(os.path.join(where, "minimal.log"), MINIMAL_LOG)
        out = os.path.join(where, "ranges.json")
        _, said_out, _ = said(fb.cmd_collect, default, minimal, out)
        self.assertEqual("collected 2 features -> %s\n" % out, said_out)
        self.assertEqual(
            {
                "_baseline": {"default": [1000, 100], "minimal": [500, 50]},
                "A": {"default": {"flash": 3000, "ram": 50}, "minimal": {"flash": 100, "ram": 10}},
                "B": {"minimal": {"flash": 400, "ram": 40}},
            },
            json.loads(read(out)),
        )
        put(minimal, "B\t900\t90\n")
        said(fb.cmd_collect, default, minimal, out)
        self.assertEqual({"B": {}}, {k: v for k, v in json.loads(read(out)).items() if k == "B"})


FOOTPRINTS = {
    "core/x": {"flash_bytes": 900000, "ram_bytes": 1},
    "Small": {"flash_bytes": 1000, "ram_bytes": 1},
    "A+B": {"example": "L7-Application/AB", "flash_bytes": 500000, "ram_bytes": 120},
    "C+A": {"example": "L4-Transport/CA", "flash_bytes": 600000, "ram_bytes": 130},
    "A": {"example": "Foundation/A", "flash_bytes": 450000, "ram_bytes": 110},
    "D": {"example": "L5-Session/D", "flash_bytes": 400200, "ram_bytes": 100},
}


class TheBudgetFigures(unittest.TestCase):
    def test_the_example_of_a_feature_takes_the_closest_key(self):
        self.assertIs(FOOTPRINTS["A"], fb._example_for("A", FOOTPRINTS))
        self.assertIs(FOOTPRINTS["A+B"], fb._example_for("B", FOOTPRINTS))
        self.assertIsNone(fb._example_for("Small", FOOTPRINTS))
        self.assertIsNone(fb._example_for("x", FOOTPRINTS))

    def test_worst_case_takes_the_right_figures(self):
        base = [400000, 100]
        ranges = {
            "A": {"default": {"flash": 3000, "ram": 5}, "minimal": {"flash": 60000, "ram": 900}},
            "B": {"default": {"flash": 10, "ram": 1}},
            "E": {"default": {"flash": 700, "ram": 2}, "minimal": {"flash": 900, "ram": 3}},
        }
        self.assertEqual((60000, 900), fb.worst_case("A", ranges, FOOTPRINTS, base))
        self.assertEqual((100000, 20), fb.worst_case("B", ranges, FOOTPRINTS, base))
        self.assertEqual((900, 3), fb.worst_case("E", ranges, FOOTPRINTS, base))
        self.assertIsNone(fb.worst_case("F", ranges, FOOTPRINTS, base))


class TheBudgetReadme(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        self.readme = os.path.join(self.where, "README.md")
        region_file(self.readme, dr.Region(self.readme, "FOOTPRINT BUDGET", dr.tool_id(fb.__file__)))
        self.ranges = put(
            os.path.join(self.where, "ranges.json"),
            json.dumps(
                {
                    "_baseline": {"default": [409600, 51200]},
                    "E": {"default": {"flash": 100, "ram": 600}},
                    "G": {"default": {"flash": 100, "ram": 100}},
                    "H": {},
                }
            ),
        )
        self.footprints = put(os.path.join(self.where, "footprints.json"), json.dumps(FOOTPRINTS))

    def test_the_block_counts_each_feature_over_the_floor(self):
        rc, out, _ = said(fb.cmd_readme, self.ranges, self.footprints, self.readme)
        self.assertEqual((0, "  3 feature rows"), (rc, out.splitlines()[-1]))
        text = read(self.readme)
        self.assertIn("is **400 KB flash / 50.0 KB RAM** on a chip", text)
        self.assertIn("**[Build footprint of each feature →](docs/FOOTPRINTS.md)**: 3 features", text)

    def test_without_footprints_or_a_baseline(self):
        put(self.ranges, json.dumps({"E": {"default": {"flash": 100, "ram": 600}}}))
        said(fb.cmd_readme, self.ranges, os.path.join(self.where, "absent.json"), self.readme)
        text = read(self.readme)
        self.assertIn("is **0 KB flash / 0.0 KB RAM**", text)
        self.assertIn("(docs/FOOTPRINTS.md)**: 1 features", text)

    def test_main_takes_each_command(self):
        out = os.path.join(self.where, "collected.json")
        logs = [put(os.path.join(self.where, n), MINIMAL_LOG) for n in ("d.log", "m.log")]
        self.assertEqual(0, said(fb.main, ["collect", *logs, out])[0])
        self.assertTrue(os.path.isfile(out))
        self.assertEqual(0, said(fb.main, ["readme", self.ranges, self.footprints, self.readme])[0])
        with self.assertRaisesRegex(SystemExit, "usage: feature_budget.py collect"):
            fb.main(["readme", self.ranges])

    def test_it_runs_as_main(self):
        with argv("readme", self.ranges, self.footprints, self.readme), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(fb.__file__, run_name="__main__")
        self.assertEqual(0, stopped.exception.code)


MODULES = {
    "src/server/peripherals/notes.txt": "a file, and not a module\n",
    "src/server/peripherals/sensor/sensor.h": (
        '#include "peripherals/i2c.h"\nint protocore_sensor_build_frame_init(int x);\n'
        "int protocore_sensor_begin(struct SensorInternal *c,\n                          int addr);\n"
    ),
    "src/server/peripherals/sensor/sensor.c": "#if PROTOCORE_ENABLE_SENSOR\nprotocore_sensor_begin(c, 0x40);\n#endif\n",
    "src/services/radio/uart_dev/uart_dev.h": "int protocore_uart_dev_begin(int rx_pin, int tx_pin);\n",
    "src/services/radio/uart_dev/uart_dev.c": "#if PROTOCORE_ENABLE_LORA\n#endif\n",
    "src/services/radio/spibus/spibus.h": "void protocore_spibus_init(struct spibus_bus *b);\n",
    "src/services/radio/spibus/spibus.c": "#if PROTOCORE_ENABLE_RADIO_X\n#endif\n",
    "src/services/radio/gizmo/gizmo.h": (
        "int protocore_i2c_init(void);\nint protocore_gizmo2_begin(void);\nstruct can_frame f;\n"
    ),
    "src/services/radio/codec/codec.h": "int protocore_codec_encode(int x);\n",
    "src/services/radio/link/link.h": "int protocore_link_open_init(int fd);\n",
    "src/protocore_config.h": (
        "#define PROTOCORE_ENABLE_SENSOR 1\n#ifndef PROTOCORE_ENABLE_RADIO_X\n#endif\n#define PROTOCORE_ENABLE_LORA 1\n"
    ),
}
FEATURES = [
    {"name": "Sensor", "flag": "`PROTOCORE_ENABLE_SENSOR`"},
    {"name": "LoRa", "flag": "PROTOCORE_ENABLE_LORA"},
    {"name": "Prose", "flag": None},
]
GROUPS = {"Sensor": "Sensing", "LoRa": "Long range"}


class TheHardwareTable(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel, text in MODULES.items():
            put(os.path.join(self.where, rel), text)
        self.doc = os.path.join(self.where, "HARDWARE_HOOKUP.md")
        region = dr.Region(self.doc, "HARDWARE TABLE", dr.tool_id(ghr.__file__))
        region_file(self.doc, region)
        groups = [("src/server", "peripherals"), ("src/services", "radio"), ("src/services", "absent")]
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(ghr, ROOT=self.where, DOC=self.doc, REGION=region, HW_GROUPS=groups))
        self.stack.enter_context(
            patched(
                ghr.tax,
                parse_features=lambda: FEATURES,
                group_of=GROUPS.get,
                group_order=lambda: ["Physical", "Sensing"],
            )
        )

    def tearDown(self):
        self.stack.close()

    def test_classify(self):
        self.assertEqual("I2C", ghr.classify('#include "peripherals/i2c.h"', ""))
        self.assertEqual("UART", ghr.classify("", "f(int rx_pin, int tx)"))
        self.assertEqual("SPI (caller-supplied bus)", ghr.classify("struct x_bus *b", "f()"))
        self.assertEqual("CAN", ghr.classify("twai", "f()"))
        self.assertEqual("codec only - caller owns the link", ghr.classify("", ""))
        self.assertEqual("caller-supplied link", ghr.classify("", "f()"))
        self.assertEqual("", ghr.read(os.path.join(self.where, "absent")))

    def test_the_table(self):
        with argv():
            rc, out, err = said(ghr.main)
        self.assertEqual(
            (0, "  6 modules across 3 groups (2 bridged to the feature taxonomy)"), (rc, out.splitlines()[-1])
        )
        self.assertIn("hardware group missing on disk: src/services/absent", err)
        self.assertIn("FEATURES.md gap: 4 hardware module(s) have no usable entry", err)
        self.assertIn("src/services/radio/spibus  ->  PROTOCORE_ENABLE_RADIO_X", err)
        self.assertIn(
            "src/services/radio/codec  ->  (no PROTOCORE_ENABLE_* found; expected PROTOCORE_ENABLE_CODEC)", err
        )
        text = read(self.doc)
        self.assertIn("**6 modules** attach to something physical.", text)
        groups = [line for line in text.splitlines() if line.startswith("### ")]
        self.assertEqual(["### Sensing", "### Long range", "### radio"], groups)
        for row in (
            "| `sensor` | I2C | `protocore_sensor_begin(struct SensorInternal *c, int addr)` "
            "| `PROTOCORE_ENABLE_SENSOR` |",
            "| `uart_dev` | UART | `protocore_uart_dev_begin(int rx_pin, int tx_pin)` | `PROTOCORE_ENABLE_LORA` |",
            "| `spibus` | SPI (caller-supplied bus) | `protocore_spibus_init(struct spibus_bus *b)` "
            "| `PROTOCORE_ENABLE_RADIO_X` |",
            "| `gizmo` | CAN | `protocore_gizmo2_begin(void)` | - |",
            "| `codec` | codec only - caller owns the link | _none (pure codec)_ | - |",
            "| `link` | caller-supplied link | `protocore_link_open_init(int fd)` | - |",
        ):
            self.assertIn(row, text)
        with argv("--check"):
            rc, out, _ = said(ghr.main)
        self.assertEqual(0, rc)
        self.assertNotIn("modules across", out)

    def test_a_table_with_each_module_placed(self):
        with patched(ghr, HW_GROUPS=[("src/server", "peripherals")]), argv():
            rc, out, err = said(ghr.main)
        self.assertEqual(
            (0, "  1 modules across 1 groups (1 bridged to the feature taxonomy)", ""), (rc, out.splitlines()[-1], err)
        )

    def test_without_the_taxonomy(self):
        def absent():
            raise OSError("no FEATURES.md")

        with patched(ghr.tax, parse_features=absent), argv():
            _, _, err = said(ghr.main)
        self.assertIn("note: taxonomy unavailable (no FEATURES.md); grouping by directory", err)
        groups = [line for line in read(self.doc).splitlines() if line.startswith("### ")]
        self.assertEqual(["### peripherals", "### radio"], groups)


class TheHardwareProgram(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(ghr.__file__, run_name="__main__")
        self.assertEqual(0, stopped.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
