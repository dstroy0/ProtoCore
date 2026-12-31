#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for machine.py that need no compiler. The proof with real compilers is `machine prove` and `prove-behavior`.

python tools/ci_tooling/trace/test_machine.py
"""

import collections
import concurrent.futures
import contextlib
import io
import os
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import machine, matrix  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_machine").replace(os.sep, "/")
SOURCE = WORK + "/src/frame.c"
FULL = "gcc -DA=1 -DB=1 -flto -MD -MT x -MF x.d -o x.o -c " + SOURCE
SMALL = "gcc -DC=1 -o y.o -c " + SOURCE
READER = dict(vars(machine.verify))  # the functions of idemIP, before a test replaces one
CLAUSE = ("RFC700-1-MUST-1", "the text", ["frame_begin"])


def done(code=0, text=""):
    return types.SimpleNamespace(returncode=code, stdout=text.encode())


class Threads(concurrent.futures.ThreadPoolExecutor):
    """A pool that keeps the work in this process, where the test has its replacements."""


class Machine(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK + "/src")
        self.put("src/frame.c", "int frame_begin(void)\n{\n    return 1;\n}\n")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.replace(matrix, "ROOT", WORK)
        for name in ("ROOT", "commands", "group_of"):
            self.replace(machine.verify, name, getattr(machine.verify, name))
        self.whole = types.SimpleNamespace(
            tree=types.SimpleNamespace(where={"frame_begin": "src/frame.c:frame_begin"}), rows={}, register=None
        )

    def replace(self, owner, name, value):
        real = READER.get(name)
        if owner is machine.verify and callable(value) and value is not real:
            # The stand-in takes the operands of the reader of idemIP and no others
            value = mock.create_autospec(real, side_effect=value)
        self.stack.enter_context(mock.patch.object(owner, name, value))

    def put(self, name, text):
        os.makedirs(os.path.dirname(WORK + "/" + name), exist_ok=True)
        with open(WORK + "/" + name, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def listing(self, *lines):
        self.replace(machine.check_libc, "run", lambda words, where: "\n".join(lines) or None)

    def said(self, call, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = call(*args)
        return result, out.getvalue()

    def readers(self, wrong=(), code=None, lost=()):
        """Replaces the compilers: the reader gives @p wrong, @p lost, and the instructions @p code of each build."""
        self.replace(machine.concurrent.futures, "ProcessPoolExecutor", Threads)
        self.replace(machine.verify, "objdump_name", lambda: "objdump")
        self.replace(machine.verify, "ir", lambda *_: (list(wrong), {"src/frame.c": "ir"}, ({"frame_begin"}, {})))
        self.replace(machine.verify, "functions_by_line", dict)
        self.replace(machine.verify, "code", lambda *_: (dict(code or {}), list(lost)))
        self.replace(machine.verify, "write_tables", lambda *_: None)
        self.replace(machine.verify, "write_audit", lambda *_: 1)


class TheObjects(Machine):
    def test_each_compile_of_a_source_one_time_and_the_longest_one_first(self):
        self.listing(SMALL, FULL, FULL.replace("x.o", "z.o"), "ar qc libx.a")
        self.assertEqual({SOURCE: [FULL, SMALL]}, machine.commands_in("build"))

    def test_a_build_with_no_command(self):
        self.listing()
        self.assertEqual({}, machine.commands_in("build"))

    def test_each_compiler_has_an_object_of_its_own(self):
        rows = machine.rows_of({SOURCE: FULL}, "build", WORK + "/out")
        self.assertEqual([name for name, _ in machine.KINDS], list(rows))
        source, target, words, where = rows["clang"][0]
        self.assertEqual(("src/frame.c", "build"), (source, where))
        self.assertEqual("clang", words[0])
        self.assertEqual(target, words[words.index("-o") + 1])
        self.assertIn("-g", words)
        self.assertNotIn("-flto", words)

    def test_a_compile_that_fails_has_its_first_error_in_the_output(self):
        rows = machine.rows_of({SOURCE: FULL}, WORK, WORK + "/out", (("gcc", "gcc"),))
        for result, says in ((done(1, "note\nx.c:1: error: no\nnote"), "x.c:1: error: no"), (done(4), "exit 4")):
            with mock.patch.object(machine.subprocess, "run", return_value=result):
                self.assertEqual(["gcc: src/frame.c does not compile: " + says], machine.compile_all(rows))
        with mock.patch.object(machine.subprocess, "run", return_value=done()):
            self.assertEqual([], machine.compile_all(rows))

    def test_the_clauses_that_the_host_build_has(self):
        header = ("RFC700-1-MUST-2", "the text", ["frame_mask"])
        other = ("RFC700-1-MUST-3", "the text", ["board_begin"])
        self.whole.tree.where.update(frame_mask="src/frame.h:frame_mask", board_begin="src/board.c:board_begin")
        self.replace(machine.verify, "clauses_of", lambda _, own: [CLAUSE, header, other])
        self.assertEqual(([CLAUSE, header], [other]), machine.clauses_in(self.whole, {"src/frame.c"}))


class TheComparison(Machine):
    ROWS = {name: [("src/frame.c", "x.o", ["gcc", SOURCE], WORK)] for name, _ in machine.KINDS}
    HAS = {"frame_begin": [("frame_begin", "ret")]}

    def test_each_part_gives_what_is_wrong(self):
        self.readers(["one"], self.HAS, ["two"])
        self.replace(machine.verify, "clauses_of", lambda _, own: [CLAUSE])
        problems, out = self.said(machine.check_objects, self.ROWS, self.whole, WORK)
        self.assertEqual(["one", "gcc: two", "gcc-14: two", "clang: two"], problems)
        self.assertIn("1 clauses in 1 functions, 0 with no code", out)
        self.assertIs(self.ROWS["gcc"], machine.verify.commands("gcc"))
        self.assertEqual("", machine.verify.group_of("gcc"))

    def absent(self, lines, compile_says=()):
        self.replace(machine.verify, "clauses_of", lambda _, own: [CLAUSE])
        self.replace(machine.verify, "holders", lambda *_: [])
        self.replace(machine, "compile_all", lambda rows: list(compile_says))
        return self.said(machine.check_objects, self.ROWS, self.whole, WORK, ({"src/frame.c": lines}, WORK, WORK))[0]

    def test_a_clause_with_no_code_in_any_compile(self):
        self.readers()
        wrong = ["RFC700-1-MUST-1: frame_begin has no code in clang gcc gcc-14"]
        self.assertEqual(wrong, self.absent([FULL]))
        self.assertEqual(wrong, self.absent([FULL, SMALL]))
        self.whole.tree.where = {}
        self.assertEqual([], self.absent([FULL]))

    def test_a_clause_with_its_code_behind_other_features(self):
        self.readers()
        reads = []

        def code(*_):
            reads.append(1)
            return (self.HAS if len(reads) > 3 else {}), []

        self.replace(machine.verify, "code", code)
        self.assertEqual([], self.absent([FULL, SMALL]))

    def test_other_features_that_do_not_compile(self):
        self.readers()
        self.assertIn("no", self.absent([FULL, SMALL], ["no"]))


class TheBehavior(Machine):
    def builds(self, one, other):
        """Two builds with the program p, which prints @p one and @p other."""
        for name in ("one", "other"):
            self.put(name + "/env/p", "")
            self.put(name + "/env/p.d", "")
            os.makedirs(WORK + "/" + name + "/env/folder", exist_ok=True)
        texts = {"one": one, "other": other}

        def run(words, cwd, **_):
            result = texts[os.path.basename(cwd)]
            if isinstance(result, Exception):
                raise result
            return result

        self.replace(machine.subprocess, "run", run)
        return self.said(machine.check_behavior, WORK + "/one", WORK + "/other")[0]

    def test_two_programs_that_print_the_same(self):
        self.assertEqual([], self.builds(done(0, "a\nb\n"), done(0, "a\nb\n")))

    def test_a_difference_shows_both_lines(self):
        self.assertEqual(["p: the two builds differ\n    b\n    c"], self.builds(done(0, "a\nb\n"), done(0, "a\nc\n")))

    def test_the_line_number_of_the_log_of_a_dependency_does_not_count(self):
        log = "/x/.pio/libdeps/host/Unity/src/unity.c:%d:error: the line moves\n"
        self.assertEqual([], self.builds(done(0, log % 702), done(0, log % 704)))
        self.assertEqual(1, len(self.builds(done(0, "src/a.c:702:x\n"), done(0, "src/a.c:704:x\n"))))

    def test_a_failure_in_both(self):
        self.assertEqual(["p: exit 1 in the two builds"], self.builds(done(1), done(1)))

    def test_a_program_that_does_not_end(self):
        late = subprocess.TimeoutExpired("p", 1)
        self.assertEqual(["p: exit: it runs for more than 300 s in the two builds"], self.builds(late, late))

    def test_a_program_that_one_build_does_not_have(self):
        self.builds(done(), done())
        os.remove(WORK + "/other/env/p")
        problems = self.said(machine.check_behavior, WORK + "/one", WORK + "/other")[0]
        self.assertEqual(["p: the two builds differ\n    exit 0\n    exit: the build does not have it"], problems)

    def test_no_program(self):
        problems = self.said(machine.check_behavior, WORK + "/none", WORK + "/none")[0]
        self.assertEqual([WORK + "/none has no test program"], problems)


class TheProof(Machine):
    def rows(self):
        return machine.rows_of({SOURCE: FULL}, WORK, WORK + "/out", (("gcc", "gcc"), ("clang", "clang")))

    def proof(self, answers):
        answers = iter(answers)
        self.replace(machine, "compile_all", lambda rows: [])
        self.replace(machine, "check_objects", lambda rows, whole, out: next(answers))
        self.replace(machine.verify, "clauses_of", lambda _, own: [CLAUSE])
        return machine.prove(self.rows(), self.whole, WORK + "/out")

    def test_each_defect_has_its_name(self):
        timed = ["src/frame.c:protocore_planted has other instructions from its IR"]
        self.assertEqual((3, []), self.proof([[], timed, ["gcc: ret in protocore_planted has no source"]]))
        with open(WORK + "/out/planted/frame.c", encoding="utf-8") as source:
            text = source.read()
        self.assertTrue(text.startswith('#line 1 "'))
        self.assertIn("protocore_planted", text)

    def test_a_part_that_sees_nothing(self):
        count, blind = self.proof([[], [], []])
        self.assertEqual((3, 2), (count, len(blind)))

    def test_a_copy_with_no_defect_must_pass(self):
        self.assertEqual((0, ["the copy of a source with no defect: no"]), self.proof([["no"]]))

    def planted_case(self, builds, problems):
        self.put(machine.CASE, "void test_one(void)\n{\n    TEST();\n}\n")
        seen = []

        def run(words, where):
            with open(WORK + "/" + machine.CASE, encoding="utf-8") as source:
                seen.append(source.read())
            return builds

        self.replace(machine.check_libc, "run", run)
        self.replace(machine, "check_behavior", lambda *_: problems)
        found = machine.prove_behavior("one", "other")
        self.assertIn("{\n#ifdef __clang__\n    TEST_ASSERT_TRUE(0);", seen[0])
        with open(WORK + "/" + machine.CASE, encoding="utf-8") as source:
            self.assertEqual("void test_one(void)\n{\n    TEST();\n}\n", source.read())
        return found

    def test_a_case_that_fails_in_one_build(self):
        self.assertEqual([], self.planted_case("", ["native_sse: the two builds differ"]))
        self.assertEqual(["a case that fails in one build alone has no name in the output"], self.planted_case("", []))
        self.assertEqual(["native_sse does not build with a defect in it"], self.planted_case(None, []))


class TheCommand(Machine):
    def test_the_parts(self):
        calls = collections.Counter()

        def part(name, result):
            def call(*_):
                calls[name] += 1
                return result

            self.replace(machine, name, call)

        self.listing(FULL)
        for name, result in (
            ("read_matrix", self.whole),
            ("compile_all", []),
            ("check_objects", ["wrong"]),
            ("prove", (3, [])),
            ("check_behavior", []),
            ("prove_behavior", []),
        ):
            part(name, result)
        out = WORK + "/out"
        self.assertEqual((1, "wrong\n1 failures\n"), self.said(machine.main, ["objects", out, WORK]))
        self.assertEqual(
            (0, "3 defects, 0 that no part names\n0 failures\n"), self.said(machine.main, ["prove", out, WORK])
        )
        self.assertEqual(0, self.said(machine.main, ["behavior", WORK, WORK])[0])
        self.assertEqual(0, self.said(machine.main, ["prove-behavior", WORK, WORK])[0])
        self.assertEqual(6, len(calls))

    def test_a_build_with_no_source(self):
        self.listing()
        with self.assertRaises(SystemExit):
            machine.main(["objects", WORK + "/out", WORK])

    def test_the_matrix_of_this_tree(self):
        self.replace(matrix, "read_corpus", dict)
        self.replace(matrix, "read_tree", list)
        self.replace(matrix, "set_for_this_tree", lambda: None)
        self.assertEqual({}, machine.read_matrix().rows)


if __name__ == "__main__":
    unittest.main()
