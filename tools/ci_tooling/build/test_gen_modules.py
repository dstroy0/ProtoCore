#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_modules, which audits the module declarations against the includes of the sources.
#
#   Usage:  python tools/ci_tooling/build/test_gen_modules.py
#
# Each test makes a small tree under build/test_gen_modules/ and points the module at it. The tracked files do not
# change.

import contextlib
import io
import os
import runpy
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import gen_modules as gm

WORK = os.path.join(ROOT, "build", "test_gen_modules")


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


def said(call, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


def put(root, path, text=""):
    full = os.path.join(root, *path.split("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


FILES = {
    "src/protocore_config.h": "",
    "src/CMakeLists.txt": "add_subdirectory(net)\n",
    "src/net/net.h": '#include "codec/codec.h"\n',
    "src/net/net.c": (
        '#include "protocore_config.h"\n#include "net.h"\n#include "local.h"\n#include "missing.h"\n'
        '#include "codec/codec.h"\n#if PROTOCORE_ENABLE_NET\nint net;\n#endif\n'
    ),
    "src/net/local.h": '#include "protocore_config.h"\n',
    "src/net/CMakeLists.txt": (
        "protocore_add_module(net\n  SOURCES net.c gone.c GATE PROTOCORE_ENABLE_OTHER\n"
        "  DEPS codec ghost mmgr stale_one PRIVATE_DEPS net/local\n)\n"
    ),
    "src/codec/codec.h": '#include "net/net.h"\n',
    "src/codec/codec.c": '#include "codec.h"\nint codec;\n',
    "src/codec/CMakeLists.txt": "protocore_add_module(codec\n  SOURCES codec.c\n  GATE PROTOCORE_ENABLE_CODEC\n)\n",
    "src/plain/plain.c": "#if PROTOCORE_ENABLE_PLAIN\nint p;\n#endif\n",
    "src/plain/CMakeLists.txt": "protocore_add_module(plain\n  SOURCES plain.c\n)\n",
    "src/ok/ok.c": "#if PROTOCORE_ENABLE_OK\nint ok;\n#endif\n",
    "src/ok/CMakeLists.txt": (
        "protocore_add_module(ok\n  SOURCES ok.c\n  GATE PROTOCORE_ENABLE_OK AND PROTOCORE_HAS_X\n  DEPS mmgr\n)\n"
    ),
    "src/old/CMakeLists.txt": "protocore_add_module(old\n)\n",
    "ports/p/CMakeLists.txt": "protocore_add_module(ports/wrong\n)\n",
    "build/CMakeLists.txt": "protocore_add_module(skipped\n  DEPS nothing\n)\n",
}


def module_tree(name):
    root = os.path.join(WORK, name)
    shutil.rmtree(root, ignore_errors=True)
    for path, text in FILES.items():
        put(root, path, text)
    return root


class TheGates(unittest.TestCase):
    def test_gate_condition(self):
        self.assertEqual(
            "PROTOCORE_ENABLE_A || PROTOCORE_HAS_B", gm.gate_condition("#if (PROTOCORE_ENABLE_A || PROTOCORE_HAS_B)")
        )
        self.assertEqual(
            "PROTOCORE_ENABLE_A && (PROTOCORE_HAS_B)",
            gm.gate_condition("# if PROTOCORE_ENABLE_A && (PROTOCORE_HAS_B) "),
        )
        self.assertIsNone(gm.gate_condition("#ifdef PROTOCORE_ENABLE_A"))
        self.assertIsNone(gm.gate_condition("#if defined(PROTOCORE_ENABLE_A)"))
        self.assertIsNone(gm.gate_condition("#if PROTOCORE_ENABLE_A && FOO"))
        self.assertEqual("A AND B OR C", gm.cmake_gate(" A && B || C "))

    def test_file_gate_needs_the_whole_body(self):
        whole = '/* licence */\n#include "x.h"\n#if PROTOCORE_ENABLE_A && PROTOCORE_HAS_B\nint a;\n#endif // end\n'
        self.assertEqual("PROTOCORE_ENABLE_A AND PROTOCORE_HAS_B", gm.file_gate(whole))
        self.assertEqual("PROTOCORE_ENABLE_A", gm.file_gate("#if PROTOCORE_ENABLE_A\n#endif\n"))
        nested = "#if PROTOCORE_ENABLE_A\n#if X\n#endif\nint a;\n#endif\n/* tail */\n"
        self.assertEqual("PROTOCORE_ENABLE_A", gm.file_gate(nested))
        self.assertIsNone(gm.file_gate("#if PROTOCORE_ENABLE_A\n#include <a.h>\n#endif\nint a;\n"))
        self.assertIsNone(gm.file_gate("#endif\nint a;\n#if PROTOCORE_ENABLE_A\nint b;\n#endif\n"))
        self.assertIsNone(gm.file_gate("#if X\nint a;\n#endif\n"))


class TheGraph(unittest.TestCase):
    def setUp(self):
        self.root = module_tree(self.id().rsplit(".", 1)[-1])
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gm, ROOT=self.root, SRC=os.path.join(self.root, "src")))

    def tearDown(self):
        self.stack.close()

    def graph(self):
        mods, owner = gm.discover()
        gm.scan(mods)
        return mods, owner, gm.resolve(mods, owner)

    def test_target_name_drops_the_repeat(self):
        src = os.path.join(self.root, "src")
        self.assertEqual("pc_a", gm.target_name(os.path.join(src, "a", "a.c")))
        self.assertEqual("pc_a_b_c", gm.target_name(os.path.join(src, "a", "b-c.c")))
        self.assertEqual("pc_x", gm.target_name(os.path.join(src, "x.c")))

    def test_discover_scan_and_resolve(self):
        mods, owner, unowned = self.graph()
        self.assertEqual({"pc_net", "pc_net_local", "pc_codec", "pc_plain", "pc_ok"}, set(mods))
        self.assertEqual("pc_net_local", owner["net/local.h"])
        self.assertNotIn("protocore_config.h", owner)
        self.assertIsNone(mods["pc_plain"]["h"])
        self.assertEqual({"missing.h": {"pc_net"}}, unowned)
        self.assertEqual((["pc_codec"], ["pc_net_local"]), (mods["pc_net"]["public"], mods["pc_net"]["private"]))
        self.assertEqual("PROTOCORE_ENABLE_NET", mods["pc_net"]["gate"])
        self.assertIsNone(mods["pc_net_local"]["gate"])
        self.assertEqual([["pc_codec", "pc_net"]], gm.cycles(mods))

    def test_cycles_skips_an_unknown_name_and_a_finished_one(self):
        mods = {"a": {"public": ["b", "ghost"]}, "b": {"public": []}, "c": {"public": ["b"]}}
        self.assertEqual([], gm.cycles(mods))

    def test_decl_calls_and_declared(self):
        self.assertEqual([], gm.decl_calls("protocore_add_module("))
        self.assertEqual([("a", "")], gm.decl_calls("protocore_add_module(a\n)\nprotocore_add_module(b\n"))
        decl = gm.declared()
        self.assertNotIn("skipped", decl)
        self.assertEqual(
            {
                "gate": "PROTOCORE_ENABLE_OTHER",
                "deps": ["codec", "ghost", "mmgr", "net/local", "stale_one"],
                "dir": "src/net",
                "sources": ["net.c", "gone.c"],
                "header_only": False,
            },
            decl["net"],
        )
        self.assertEqual("PROTOCORE_ENABLE_OK AND PROTOCORE_HAS_X", decl["ok"]["gate"])
        self.assertEqual(("", [], []), (decl["old"]["gate"], decl["old"]["deps"], decl["old"]["sources"]))
        self.assertEqual("ports/p", decl["ports/wrong"]["dir"])

    def test_audit_names_each_disagreement(self):
        mods, _owner, unowned = self.graph()
        code, out, err = said(gm.audit, mods, unowned, strict=True)
        self.assertEqual(1, code)
        self.assertIn("11 declaration(s) disagree with the sources", err)
        for row in (
            "modules declared            : 6  (5 under src/)",
            "headers no module owns    : 1 (--unowned to list)",
            "no declaration         net/local",
            "declared but no module old",
            "gate                   codec                                          declares PROTOCORE_ENABLE_CODEC, "
            "source has no gate",
            "gate                   net                                            declares PROTOCORE_ENABLE_OTHER, "
            "source gates on PROTOCORE_ENABLE_NET",
            "gate                   plain                                          source gates on "
            "PROTOCORE_ENABLE_PLAIN, declaration states none",
            "undeclared dependency  codec                                          ['net']",
            "dependency             net                                            DEPS ghost, which no CMakeLists",
            "dependency             net                                            DEPS stale_one, which no",
            "source                 net                                            SOURCES gone.c, which is not in "
            "src/net",
            "path                   ports/wrong                                    is declared in ports/p",
            "declares an unused dep    : 1",
        ):
            self.assertIn(row, out)
        self.assertEqual(0, said(gm.audit, mods, unowned, strict=False)[0])

    def test_audit_maps_a_dependency_outside_the_graph(self):
        mods = {
            "pc_a": {"c": "src/a/a.c", "h": None, "gate": None, "deps": ["pc_b", "pc_gone"]},
            "pc_b": {"c": None, "h": "lib/b/b.h", "gate": None, "deps": []},
        }
        decl = {"a": {"gate": "", "deps": ["lib/b"], "dir": "src/a", "sources": []}}
        with patched(gm, declared=lambda: decl):
            code, out, _ = said(gm.audit, mods, {}, strict=True)
        self.assertEqual(1, code)
        self.assertIn("no declaration         lib/b", out)
        self.assertIn("dependency             a                                              DEPS lib/b", out)


class TheMain(unittest.TestCase):
    def setUp(self):
        self.root = module_tree(self.id().rsplit(".", 1)[-1])
        self.argv = sys.argv

    def tearDown(self):
        sys.argv = self.argv

    def main(self, *argv, **patches):
        sys.argv = ["gen_modules", *argv]
        with patched(gm, ROOT=self.root, SRC=os.path.join(self.root, "src"), **patches):
            return said(gm.main)

    def test_each_view(self):
        code, out, _ = self.main("--graph")
        self.assertEqual(0, code)
        self.assertIn("pc_net  (src/net/net.c)  [PROTOCORE_ENABLE_NET]\n      -> pc_codec\n", out)
        self.assertIn("pc_net_local  (None)\n", out)
        code, out, _ = self.main("--unowned")
        self.assertEqual((0, "%-60s wanted by 1 module(s)\n" % "missing.h"), (code, out))
        code, out, _ = self.main("--cycles")
        self.assertEqual(1, code)
        self.assertIn("cycle of 2:\n   %-52s -> pc_net\n" % "pc_codec", out)
        self.assertEqual((0, "no dependency cycles\n", ""), self.main("--cycles", cycles=lambda mods: []))
        self.assertEqual(0, self.main()[0])
        self.assertEqual(1, self.main("--check")[0])

    def test_the_tree_agrees_and_the_script_runs_as_main(self):
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "gen_modules.py"), "--check"], capture_output=True, text=True
        )
        self.assertEqual((0, ""), (run.returncode, run.stderr))
        sys.argv = ["gen_modules", "--cycles"]
        with self.assertRaises(SystemExit) as stopped, contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(os.path.join(HERE, "gen_modules.py"), run_name="__main__")
        self.assertEqual(0, stopped.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
