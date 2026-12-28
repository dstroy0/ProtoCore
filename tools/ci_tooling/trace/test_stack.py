#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for stack: the deepest way has the right octets, and each rule names the defect that breaks it.

Usage: python tools/ci_tooling/trace/test_stack.py
"""

import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import stack

# entry > helper > leaf, and entry > (*sink). The other branch of the entry is less deep.
FRAMES = {"entry": 100, "/tree/src/a.c:helper": 40, "leaf": 8, "other": 16}
CALLS = (("entry", "/tree/src/a.c:helper"), ("/tree/src/a.c:helper", "leaf"), ("entry", "other"))
ENTRIES = {"entry": "src/a.c", "other": "src/a.c"}


def program(frames=None, calls=CALLS, kind="static", pointers=("entry",)):
    """The text that the compiler writes for a small program."""
    lines = [
        f'node: {{ title: "{name}" label: "{name}\\n/tree/src/a.c:1:1\\n{size} bytes ({kind})" }}'
        for name, size in (frames or FRAMES).items()
    ]
    lines += [f'edge: {{ sourcename: "{one}" targetname: "{to}" label: "/tree/src/a.c:3:4" }}' for one, to in calls]
    lines += [
        f'edge: {{ sourcename: "{one}" targetname: "__indirect_call" label: "/tree/src/a.c:7:4" }}' for one in pointers
    ]
    return "\n".join(lines)


def graph_of(text):
    graph = stack.Graph(lambda place: "(*sink)" if place == ("src/a.c", 7) else "pointer")
    graph.read(text, "/tree")
    graph.joined()
    return graph


def register(limit=1000, circle="", outside=""):
    return stack.read_register(f"[limit]\nentry {limit} why\n[circle]\n{circle}\n[outside]\n{outside}\n")


def problems(text, values=None, turns=None, known=frozenset(), table=None):
    graph = graph_of(text)
    rows = stack.rows_of(stack.Depths(graph, turns or {}), ENTRIES)
    values = values or register()
    return stack.problems_of(graph, known, values, turns or {}, rows, table or stack.table_text(rows))


class Ways(unittest.TestCase):
    def test_the_deepest_way(self):
        depths = stack.Depths(graph_of(program()), {})
        self.assertEqual([("entry", 100), ("src/a.c:helper", 40), ("leaf", 8)], depths.way("entry"))
        self.assertEqual(
            [("src/a.c:entry", 148, "(*sink) 100"), ("src/a.c:other", 16, "none")], stack.rows_of(depths, ENTRIES)
        )

    def test_a_pointer_behind_a_call(self):
        depths = stack.Depths(graph_of(program(pointers=("src/a.c:helper", "/tree/src/a.c:helper"))), {})
        self.assertEqual("(*sink) 140", stack.rows_of(depths, ENTRIES)[0][2])

    def test_a_circle_counts_its_times(self):
        calls = CALLS + (("leaf", "leaf"),)
        depths = stack.Depths(graph_of(program(calls=calls)), {"leaf": 5})
        self.assertEqual(180, stack.rows_of(depths, ENTRIES)[0][1])

    def test_a_copy_of_the_compiler_stands_for_its_function(self):
        frames = dict(FRAMES)
        frames["leaf.constprop.0"] = frames.pop("leaf")
        graph = graph_of(program(frames))
        self.assertEqual(set(), graph.outside())
        self.assertEqual(148, stack.rows_of(stack.Depths(graph, {}), ENTRIES)[0][1])


class Rules(unittest.TestCase):
    def named(self, part, found):
        self.assertEqual(1, len(found), found)
        self.assertIn(part, found[0])

    def test_a_correct_program_has_no_problem(self):
        self.assertEqual([], problems(program()))

    def test_a_function_that_calls_itself(self):
        text = program(calls=CALLS + (("leaf", "/tree/src/a.c:helper"),))
        self.named("a function calls itself", problems(text))
        values = register(circle="leaf 3 why")
        self.assertEqual([], problems(text, values, {"leaf": 3}))

    def test_a_circle_that_is_not_there(self):
        self.named("[circle] leaf", problems(program(), register(circle="leaf 3 why"), {"leaf": 3}))

    def test_a_frame_with_the_size_of_a_variable(self):
        self.assertEqual(4, len(problems(program(kind="dynamic"))))

    def test_a_function_that_the_library_does_not_have(self):
        text = program(calls=CALLS + (("leaf", "memmove"),))
        self.named("memmove: the library calls it", problems(text))
        self.assertEqual([], problems(text, known={"memmove"}))
        self.assertEqual([], problems(text, register(outside="memmove why")))
        self.named("[outside] memmove", problems(program(), register(outside="memmove why")))

    def test_an_entry_over_the_limit(self):
        self.named("148 octets of stack, and the limit is 147", problems(program(), register(147)))

    def test_a_table_that_differs(self):
        text = stack.table_text([("src/a.c:entry", 147, "(*sink) 100"), ("src/a.c:other", 16, "none")])
        self.named("src/a.c:entry: docs/stack.tsv has", problems(program(), table=text))


class Register(unittest.TestCase):
    def test_values(self):
        config = ["#define LEVELS 6 ///< text\n"]
        self.assertEqual(7, stack.number_of("7", config))
        self.assertEqual(6, stack.number_of("LEVELS=6", config))
        self.assertEqual(7, stack.number_of("LEVELS=6+1", config))
        for bad in ("LEVELS=5", "OTHER=6", "LEVELS", "LEVELS=6+x"):
            self.assertRaises(SystemExit, stack.number_of, bad, config)

    def test_lines_with_a_fault(self):
        for text in ("[other]\n", "leaf 3 why\n", "[limit]\nentry 5\n", "[circle]\nleaf 3 why\n",
                     "[limit]\nentry 5 why\n[outside]\none why\none why\n"):  # fmt: skip
            self.assertRaises(SystemExit, stack.read_register, text)

    def test_the_register_of_the_tree(self):
        with open(stack.REGISTER, encoding="utf-8") as handle:
            values = stack.read_register(handle.read())
        self.assertTrue(all(values.values()))

    def test_a_function_of_a_port_is_known(self):
        self.assertIn("protocore_platform_heap_size", stack.defined(ROOT))
        self.assertNotIn("memmove", stack.defined(ROOT, ("src/server",)))


if __name__ == "__main__":
    unittest.main()
