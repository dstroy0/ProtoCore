#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for wcet.py. The proof with a real compiler and a real processor is `wcet BUILD --prove`.

python tools/ci_tooling/trace/test_wcet.py
"""

import contextlib
import io
import os
import shutil
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import machine, matrix, wcet  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_wcet").replace(os.sep, "/")
SOURCE = """#define ROWS 4
static int helper(int v)
{
    return v;
}
int run(const int *row)
{
    int sum = 0;
    for (int i = 0; i < ROWS; i++)
    {
        sum += row[i];
    }
    while (sum)
    {
        sum--;
    }
    return hooks.on_end(sum) + table->first(1) + table->second(2);
}
"""


def place(line):
    return "; %s/src/a.c:%d" % (WORK, line)


# run: a counted loop at line 9, a loop with no counter at line 13, and one call through a pointer.
LISTING = "\n".join(
    [
        "Disassembly of section .text:",
        "0000000000000000 <helper>:",
        place(4),
        "       0:      \tretq",
        "0000000000000010 <run>:",
        place(8),
        "      10:      \txorl\t%eax, %eax",
        place(9),
        "      12:      \taddl\t(%rdi), %eax",
        "      14:      \tjne\t0x12 <run+0x2>",
        place(13),
        "      16:      \tdecl\t%eax",
        "      18:      \tjne\t0x16 <run+0x6>",
        place(17),
        "      1a:      \tcallq\t*0x8(%rbx)",
        "      1c:      \tcallq\t0x0 <helper>",
        "      20:      \tcallq\t0x25 <run+0x15>",
        "\t\t0000000000000021:  R_X86_64_PLT32\toutside-0x4",
        "      25:      \tretq",
    ]
)


class Tree(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        self.put("src/a.c", SOURCE)
        self.sources = wcet.Sources(WORK)
        self.register = {part: {} for part in wcet.PARTS}

    def put(self, name, text):
        os.makedirs(os.path.dirname(WORK + "/" + name), exist_ok=True)
        with open(WORK + "/" + name, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def costs(self, listing=LISTING, entries=("run",)):
        bodies = wcet.parse_host(listing, "src/a.c", WORK)
        bodies.update({("", name): body for (_, name), body in bodies.items()})
        return wcet.Costs(bodies, self.sources, self.register, dict.fromkeys(entries, "src/a.c"))

    def why(self, costs, name):
        with self.assertRaises(wcet.Missing) as stop:
            costs.of(name, "src/a.c")
        return str(stop.exception)


class Formulas(unittest.TestCase):
    def test_a_sum_of_terms(self):
        cost = wcet.Cost({("", ()): 3}).plus(wcet.Cost({("run", ()): 1}))
        self.assertEqual("3 + run", cost.shown())
        self.assertEqual("6 + 2*run", cost.times(2).shown())
        self.assertEqual("3*ROWS + ROWS*run", cost.times("ROWS").shown())
        self.assertEqual("0", cost.times(0).shown())
        self.assertEqual("LIMIT*ms", wcet.Cost({("ms", ()): 1}).times("LIMIT").shown())

    def test_the_most_has_the_most_of_each_term(self):
        most = wcet.most([wcet.Cost({("", ()): 3}), wcet.Cost({("", ()): 2, ("run", ()): 1})])
        self.assertEqual("3 + run", most.shown())

    def test_the_value_with_a_number_for_each_ceiling(self):
        self.assertEqual(23, wcet.value_of({("", ()): 3, ("", ("n",)): 4, ("run", ()): 9}, {"n": 5}))


class Ceilings(unittest.TestCase):
    def test_the_heads_that_state_a_ceiling(self):
        for head, ceiling in (
            ("size_t i = 0; i < MAX_CONNS; i++", "MAX_CONNS"),
            ("i = 1u; i <= 4u; ++i", "4u"),
            ("i = 0; i <= n; i++", "(n + 1)"),
            ("i = 0; i < (uint8_t)ROWS; i += 2u", "ROWS"),
            ("i = 0; ok && i < sizeof(A) / sizeof(A[0]); i++", "sizeof(A) / sizeof(A[0])"),
            ("i = 0; (i < ctx->count); i++", "ctx->count"),
            ("int s = 56; s >= 0; s -= 8", "8"),
            ("int s = 7; s > 0; s -= 2", "4"),
            ("int i = k - 1; i >= 0; i--", "k"),
            ("int i = (int)nbits - 1; i >= 0; --i", "nbits"),
            ("size_t i = id_len; i > 0u; i--", "id_len"),
            ("int i = top; i >= 0; i--", "(top + 1)"),
        ):
            self.assertEqual(ceiling, wcet.ceiling_of(head), head)

    def test_the_heads_that_state_none(self):
        for head in ("", "; i < 4; i++", "s = 56; s >= 1; s -= 8", "s = f(n) - 1; s >= 0; s--", "w = -n; w <= n; w++", "i = 0; i < 4; i += step", "i = 0; i < 4 || x; i++",
                     "i = 0; i < next(i); i++"):  # fmt: skip
            self.assertIsNone(wcet.ceiling_of(head), head)


class Host(Tree):
    def test_the_formula_of_a_function(self):
        self.register["loop"]["src/a.c:run:2"] = "sum"
        shown = self.costs().of("run", "src/a.c").shown()
        self.assertIn("ROWS", shown)
        self.assertIn("sum", shown)
        self.assertIn("(*hooks", shown.replace("pointer", "(*hooks"))
        self.assertIn("outside", shown)
        self.assertNotIn("helper", shown)

    def test_an_entry_stands_by_its_name(self):
        self.register["loop"]["src/a.c:run:2"] = "sum"
        self.assertIn("helper", self.costs(entries=("run", "helper")).of("run", "src/a.c").shown())

    def test_a_wait_gives_milliseconds(self):
        self.register["wait"]["src/a.c:run:2"] = "LIMIT_MS"
        self.assertIn("LIMIT_MS*ms", self.costs().of("run", "src/a.c").shown())

    def test_a_loop_with_no_ceiling(self):
        costs = self.costs()
        self.assertEqual("[loop] src/a.c:run:2", self.why(costs, "run"))
        self.assertEqual("[loop] src/a.c:run:2", self.why(costs, "run"))

    def test_a_loop_that_the_source_does_not_have(self):
        self.assertIn(
            "a loop that no loop of the source gives", self.why(self.costs(LISTING.replace(place(13), place(8))), "run")
        )
        self.assertIn("a place with no line", self.why(self.costs(LISTING.replace(WORK, "/other")), "run"))

    def test_a_function_that_calls_itself(self):
        listing = "\n".join(["0000000000000000 <run.localalias>:", "  0: \tcallq\t0x0 <run.localalias>", "  5: \tretq"])
        self.assertEqual("run calls itself", self.why(self.costs(listing, entries=()), "run"))
        rows = wcet.rows_of(self.costs(listing), self.sources, {"run": "src/a.c", "gone": "src/a.c"}, {})
        self.assertEqual([("src/a.c:run", "", "run calls itself")], [(row.entry, row.formula, row.why) for row in rows])

    def test_entries_that_call_each_other(self):
        call = lambda name: wcet.Cost({("", ()): 1, (name, ()): 1})  # noqa: E731
        circles = wcet.circles_of({"a": call("b"), "b": call("a"), "c": call("a"), "d": call("outside")})
        self.assertEqual({"a": "a calls itself through b", "b": "b calls itself through a"}, circles)

    def test_a_function_of_the_board_stands_by_its_name(self):
        self.put("test/core_setup/bus.h", SOURCE)
        listing = LISTING.replace(place(4), "; %s/test/core_setup/bus.h:4" % WORK)
        self.register["loop"]["src/a.c:run:2"] = "sum"
        self.assertIn("helper", self.costs(listing).of("run", "src/a.c").shown())

    def test_each_kind_of_instruction(self):
        kinds = {}
        for word, operand, symbol in (
            ("retq", "", None), ("ud2", "", None), ("callq", "*%rax", None), ("callq", "0x4 <next>", None),
            ("jmpq", "*%rax", None), ("jmp", "0x4 <run+0x4>", None), ("jmp", "0x4 <next>", None), ("je", "0x4 <run+0x4>", None),
            ("je", "0x4 <next>", None), ("rep stosq", "", None), ("movl", "%eax, %ebx", None), ("jmp", "0x4 <run+0x4>", "far"),
        ):  # fmt: skip
            step = wcet.host_step(0, word, operand, None, symbol, "run")
            kinds[(word, operand, symbol)] = (step.kind, step.to, step.name)
        self.assertEqual(
            [("end", None, None), ("end", None, None), ("call", None, None), ("call", None, "next"), ("lost", None, None),
             ("jump", 4, None), ("end", None, "next"), ("branch", 4, None), ("call", None, "next"), ("step", None, None),
             ("step", None, None), ("end", None, "far")],
            list(kinds.values()),
        )  # fmt: skip

    def test_a_static_function_that_a_relocation_names_by_its_section(self):
        listing = "\n".join(
            ["Disassembly of section .text:", "0000000000000000 <helper>:", "  0: \tretq", "0000000000000010 <run>:",
             "  10: \tcallq\t0x15 <run+0x5>", "\t\t0000000000000011:  R_X86_64_PC32\t.text-0x4", "  15: \tretq"])  # fmt: skip
        steps = wcet.parse_host(listing, "src/a.c", WORK)[("src/a.c", "run")].steps
        self.assertEqual("helper", steps[0].name)


class Source(Tree):
    def test_the_name_of_a_call_through_a_pointer(self):
        self.assertEqual("pointer", self.sources.pointer(("src/a.c", 17)))
        self.put("src/b.c", "void go(void)\n{\n    hooks.on_end(1);\n    EMBED_CALL(vector.run, 1);\n}\n")
        self.assertEqual("(*on_end)", self.sources.pointer(("src/b.c", 3)))
        self.assertEqual("(*vector.run)", self.sources.pointer(("src/b.c", 4)))
        self.assertEqual("pointer", self.sources.pointer(("src/b.c", 99)))
        self.assertEqual("pointer", self.sources.pointer(None))

    def test_the_names(self):
        self.assertEqual("src/a.c:run", self.sources.function(("src/a.c", 9)))
        self.assertEqual("src/a.c:?", self.sources.function(("src/a.c", 1000)))
        self.assertEqual([("src/a.c:run:1", "ROWS"), ("src/a.c:run:2", None)], self.sources.names("src/a.c", "run"))
        self.assertIsNone(self.sources.loop(("src/a.c", 4)))
        self.assertIsNone(self.sources.loop(("src/none.c", 4)))


class Board(Tree):
    LISTING = "\n".join(
        [
            "40000000 <helper>:",
            "D:\\lib\\src/a.c:4",
            "40000000:\tretw.n",
            "40000010 <run>:",
            "D:\\lib\\src/a.c:8",
            "40000010:\tl32r\ta8, 3ffc0000 <row> (40000000 <helper>)",
            "40000013:\tcallx8\ta8",
            "40000016:\tcallx8\ta9",
            "D:\\lib\\src/a.c:9",
            "40000019:\tloop\ta2, 40000020 <run+0x10>",
            "4000001c:\taddi.n\ta3, a3, 1",
            "D:\\lib\\src/a.c:17",
            "40000020:\tcall8\t40000000 <helper>",
            "40000023:\tbeqz.n\ta2, 40000028 <run+0x18>",
            "40000025:\tj\t40000028 <run+0x18>",
            "40000028:\tj\t40000000 <helper>",
        ]
    )

    def test_the_steps_of_a_board(self):
        bodies = wcet.parse_board(self.LISTING, WORK)
        kinds = [(step.kind, step.name) for step in bodies[("", "run")].steps]
        self.assertEqual(
            [("step", None), ("call", "helper"), ("call", None), ("branch", None), ("step", None), ("turn", None),
             ("call", "helper"), ("branch", None), ("jump", None), ("end", "helper")],
            kinds,
        )  # fmt: skip
        costs = wcet.Costs(bodies, self.sources, self.register, {})
        self.assertIn("ROWS", costs.of("run").shown())

    def test_a_jump_through_a_register_and_a_line_of_another_library(self):
        self.assertEqual("lost", wcet.board_step(0, "jx", "a8", None, {}, {}, "run").kind)
        self.assertIsNone(wcet.ours_of_board("/other/lib.c", WORK))


class Register(unittest.TestCase):
    TEXT = (
        "# head\n\n[loop]\na.c:f:1 (n + 1) the reason\n\n[wait]\na.c:f:2 LIMIT_MS a limit\n\n[class]\na.c:f caller\n"
        "\n[open]\na.c:g\n"
    )

    def test_what_bounds_a_loop(self):
        values, _, _ = wcet.read_register(self.TEXT)
        for name, ceiling, kind in (
            ("a.c:f:2", "LIMIT_MS", "clock"), ("a.c:f:1", "(n + 1)", "caller"), ("a.c:g:1", "MAX_CONNS", "define"),
            ("a.c:g:1", "size=(2u*param->n+LEN2)", "define"), ("a.c:g:1", "(10 + 4u)", "constant"),
            ("a.c:g:1", "EMBED_SIZEOF(embed_word)", "constant"), ("a.c:g:1", "n", None),
            ("a.c:f:1", "(n/EMBED_SIZEOF(CTX(work)->rx)+1)", "caller"),
            ("a.c:g:1", "(EMBED_SIZEOF(Row)/ROW_LEN+1)", "define"),
        ):  # fmt: skip
            self.assertEqual(kind, wcet.class_of(values, name, ceiling), ceiling)

    def test_it_goes_there_and_back(self):
        values, reasons, head = wcet.read_register(self.TEXT)
        self.assertEqual({"a.c:f:1": "(n + 1)"}, values["loop"])
        self.assertEqual("a limit", reasons[("wait", "a.c:f:2")])
        self.assertEqual(self.TEXT, wcet.register_text(values, reasons, head))

    def test_a_line_with_no_reason_and_a_part_with_no_rule(self):
        for text in ("[loop]\na.c:f:1 4\n", "[other]\n", "[loop]\na.c:f:1 4 one\n[wait]\na.c:f:1 5 two\n", "[class]\na.c:f other\n",
                     "[class]\na.c:f caller\na.c:f packet\n"):  # fmt: skip
            with self.assertRaises(SystemExit):
                wcet.read_register(text)


class Program(Tree):
    PAGE = "before\n<!-- BEGIN GENERATED WCET -->\nold\n<!-- END GENERATED WCET -->\nafter\n"

    def setUp(self):
        super().setUp()
        self.put("docs/wcet.md", self.PAGE)
        self.put("ceilings.txt", "# head\n\n[loop]\nsrc/a.c:run:2 sum the reason\n\n[class]\nsrc/a.c:run rows\n")
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for owner, name, value in (
            (matrix, "ROOT", WORK), (wcet, "TABLE", WORK + "/docs/wcet.tsv"), (wcet, "PAGE", WORK + "/docs/wcet.md"),
            (wcet, "REGISTER", WORK + "/ceilings.txt"), (wcet, "host_objects", lambda build, out: ({"src/a.c": "a.o"}, {}, [])),
            (wcet, "read_program", lambda objects: self.costs().bodies),
        ):  # fmt: skip
            stack.enter_context(mock.patch.object(owner, name, value))

    def run_it(self, *words):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wcet.main(["build/native"] + list(words))
        return code, out.getvalue()

    def test_a_write_and_then_a_check(self):
        self.assertEqual(1, self.run_it("--check")[0])
        self.assertEqual(0, self.run_it("--write")[0])
        code, text = self.run_it("--check")
        self.assertEqual((0, True), (code, "0 differences" in text), text)
        self.assertIn("src/a.c:run\t1: ROWS (define); 2: sum (rows)\t", matrix.rfc.read(wcet.TABLE))
        self.assertIn("No function calls itself.", matrix.rfc.read(wcet.PAGE))

    def test_each_difference_has_its_name(self):
        self.run_it("--write")
        kept = (
            "# head\n\n[loop]\nsrc/a.c:run:1 4 stated\nsrc/a.c:run:2 sum x\nsrc/a.c:run:7 4 gone\n\n"
            "[class]\nsrc/a.c:helper rows\n\n[open]\nsrc/a.c:gone\n"
        )
        self.put("ceilings.txt", kept)
        code, text = self.run_it("--check")
        self.assertEqual(1, code)
        for part in ("[class] src/a.c:run:2 has no class", "[class] src/a.c:helper has no loop", "src/a.c:gone has a formula or is not there", "states its ceiling ROWS",
                     "src/a.c:run:7 is not in the source", "docs/wcet.tsv is not the table", "docs/wcet.md does not have"):  # fmt: skip
            self.assertIn(part, text)

    def test_what_an_entry_needs(self):
        self.put("ceilings.txt", "")
        self.assertIn("[loop] src/a.c:run:2", self.run_it("--missing", "run")[1])
        self.assertNotIn("[loop]", self.run_it("--missing", "other")[1])

    def test_a_board_and_a_build_with_no_source(self):
        done = types.SimpleNamespace(stdout=Board.LISTING.encode())
        with mock.patch.object(wcet.subprocess, "run", return_value=done):
            self.assertIn("1 entries, 1 with a formula", self.run_it("--board", "objdump")[1])
        with mock.patch.object(wcet, "host_objects", return_value=({}, {}, [])):
            self.assertEqual(1, self.run_it()[0])

    def test_the_proof_gives_its_answers(self):
        with mock.patch.object(wcet, "prove", return_value=["planted_line: 9"]):
            self.assertEqual(1, self.run_it("--prove")[0])
        with mock.patch.object(wcet, "prove", return_value=[]):
            self.assertEqual(0, self.run_it("--prove")[0])


class Compile(Tree):
    def test_the_compile_with_the_most_features(self):
        self.put("src/b.c", "")
        line = "gcc %s -o x.o -c " + WORK + "/src/%s.c"
        listing = "\n".join(
            [line % ("-DA", "a"), line % ("-DA -DB", "a"), line % ("", "a"), line % ("", "b"), "ld x.o"]
        )
        with (
            mock.patch.object(matrix, "ROOT", WORK),
            mock.patch.object(wcet.check_libc, "run", return_value=listing),
            mock.patch.object(
                machine, "words_of", side_effect=lambda text, target, compiler: [compiler] + text.split()[1:]
            ),
            mock.patch.object(machine, "compile_all", side_effect=lambda rows: rows[wcet.COMPILER]),
        ):
            objects, compiles, rows = wcet.host_objects("build", WORK + "/out")
        self.assertEqual(["src/a.c", "src/b.c"], sorted(objects))
        self.assertIn("-DB", rows[0][2])
        self.assertIn("-fno-inline", rows[0][2])
        self.assertIn("-DB", compiles["src/a.c"])

    def test_the_features_that_the_source_tests_come_first(self):
        self.put("src/b.c", "#if PROTOCORE_ENABLE_X509\nint path;\n#endif\n")
        line = "gcc %s -o x.o -c " + WORK + "/src/b.c"
        off, on = "-DA -DB -DPROTOCORE_ENABLE_X509=0", '"-DPROTOCORE_ENABLE_X509=1"'
        listing = "\n".join([line % off, line % on, line % "-DA -DB -DC"])
        with (
            mock.patch.object(matrix, "ROOT", WORK),
            mock.patch.object(wcet.check_libc, "run", return_value=listing),
            mock.patch.object(machine, "words_of", side_effect=lambda text, target, compiler: text.split()),
            mock.patch.object(machine, "compile_all", side_effect=lambda rows: rows[wcet.COMPILER]),
        ):
            compiles = wcet.host_objects("build", WORK + "/out")[1]
        self.assertIn('"-DPROTOCORE_ENABLE_X509=1"', compiles["src/b.c"])

    def test_the_sizes_come_from_the_compiler(self):
        self.put("src/config/memory_sizing/sizes.h", "#ifndef ROWS\n#define ROWS 4\n#endif\n")
        os.makedirs(WORK + "/wcet", exist_ok=True)
        seen = []

        def run(words, **_):
            seen.append(words)
            if words[0] == "nm":
                return types.SimpleNamespace(stdout=b"0 05 B wcet_size_0\n0 09 B wcet_size_1\n")
            bad = len(seen) == 1
            return types.SimpleNamespace(
                returncode=int(bad), stdout=b"src_a.sizes.c:3:19: error: no variable\n" if bad else b""
            )

        with mock.patch.object(matrix, "ROOT", WORK), mock.patch.object(wcet.subprocess, "run", side_effect=run):
            self.assertEqual({"ROWS"}, wcet.default_sizes())
            words = ["gcc-13", "-DROWS=9", "-DON=1", "-c", WORK + "/src/a.c"]
            path, sizes = wcet.sizes_of(WORK, {"ROWS"}, ("src/a.c", words, ["ROWS", "ctx->LEN", "(2*ROWS)"]))
        self.assertEqual(("src/a.c", {"ROWS": 4, "(2*ROWS)": 8}), (path, sizes))
        self.assertNotIn("-DROWS=9", seen[0])
        self.assertIn("-DON=1", seen[0])
        broken = types.SimpleNamespace(returncode=1, stdout=b"a.h:1:1: error: other\n")
        with mock.patch.object(wcet.subprocess, "run", return_value=broken):
            self.assertEqual(("src/a.c", {}), wcet.sizes_of(WORK, set(), ("src/a.c", words, ["ROWS"])))
        one = types.SimpleNamespace(returncode=1, stdout=b"src_a.sizes.c:2:1: error: other\n")
        with mock.patch.object(wcet.subprocess, "run", return_value=one):
            self.assertEqual(("src/a.c", {}), wcet.sizes_of(WORK, set(), ("src/a.c", words, ["ROWS"])))

    def test_a_formula_with_its_sizes(self):
        cost = wcet.Cost(
            {("", ()): 3, ("", ("ROWS",)): 5, ("", ("ROWS", "n")): 2, ("run", ()): 1, ("ms", ("LIMIT",)): 1}
        )
        self.assertEqual("23 + 8*n + 500*ms", wcet.with_sizes(cost, {"ROWS": 4, "LIMIT": 500}))
        self.register["loop"]["src/a.c:run:2"] = "sum"
        with mock.patch.object(
            wcet, "sizes_of", side_effect=lambda out, sized, job: (job[0], dict.fromkeys(job[2], 4))
        ):
            found = wcet.all_sizes(self.costs(), self.sources, {"run": "src/a.c"}, {"src/a.c": []}, WORK)
        self.assertEqual({"src/a.c": {"ROWS": 4}}, found)

    def test_the_program_of_each_object(self):
        done = types.SimpleNamespace(stdout=LISTING.encode())
        with (
            mock.patch.object(
                wcet.concurrent.futures, "ProcessPoolExecutor", wcet.concurrent.futures.ThreadPoolExecutor
            ),
            mock.patch.object(machine.verify, "objdump_name", return_value="objdump"),
            mock.patch.object(matrix, "ROOT", WORK),
            mock.patch.object(wcet.subprocess, "run", return_value=done),
        ):
            bodies = wcet.read_program({"src/a.c": "a.o"})
        self.assertIn(("", "run"), bodies)

    @unittest.skipUnless(
        sys.platform == "linux" and shutil.which(wcet.COMPILER) and shutil.which("llvm-objdump-18"),
        "needs GCC 13 and LLVM",
    )
    def test_the_proof(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual([], wcet.prove(WORK))
            with mock.patch.object(wcet, "value_of", return_value=1), mock.patch.object(
                wcet, "ANSWERS", (("planted_line", "no"),)
            ):
                self.assertEqual(1 + len(wcet.RUNS), len(wcet.prove(WORK)))


if __name__ == "__main__":
    unittest.main()
