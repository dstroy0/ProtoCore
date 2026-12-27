#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Self-test for readclean.py: what the blind pass removes, and what it must NOT remove.

Both halves count. A pass that removes too little leaves names that it must take off. A pass that
removes too much leaves text that nobody can check. The second mistake is easier to miss, because
the output still looks blind.

The tests of the files and of main read files under build/readclean_test/.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import readclean as RC  # noqa: E402

WORK = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "build", "readclean_test"
)

FAIL = 0


def check(name, cond):
    global FAIL
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        FAIL += 1


def blind(text):
    return RC.Blinder(set()).whole(text)


print("the module's identity goes, and every role of it goes together")
b = blind(
    "typedef struct { const embed_u8 *msg; } Sha256UpdateArgs;\n"
    "typedef struct { Sha256UpdateArgs update_args; proto_bool ok; } Sha256Vars;\n"
    "extern Sha256Vars Sha256V;\n"
    "typedef struct { void (*const update)(embed_u8 *restrict work); } Sha256Ns;\n"
    "static const Sha256Ns Sha256 __attribute__((unused)) = {.update = protocore_sha256_update};\n"
)
check("the name sha256 is gone entirely", "Sha256" not in b and "sha256" not in b)
# Sha256Ns, Sha256Vars, Sha256V and Sha256 are four forms of ONE module. Four unrelated generic
# names hide the relation that the shape rests on.
stem = b.split("Vars")[0].split()[-1]
check("Ns, Vars, V and the table share one stem", all("%s%s" % (stem, s) in b for s in ("Vars", "Ns", "V")))
check("and the bare table is that stem too", ("static const %sNs %s " % (stem, stem)) in b)

print()
print("the shape's own grammar survives, or there is nothing left to check conformity against")
check("an entry still takes the borrow", "(embed_u8 *restrict work)" in b)
check("the entry is named as an entry, not as a local", "(*const e1)" in b)
check("the outcome member keeps its name", "proto_bool ok;" in b)
check("the attribute is not read as a call", "__attribute__((unused))" in b)
check("an args record keeps its role suffix", "Args " in b)

print()
print("a region's cast and its offset take the same letter")
b = blind(
    "#define SHA256_OFF_CTX 0u\n"
    "#define SHA256_OFF_STATE (SHA256_OFF_CTX + 64u)\n"
    "#define SHA256_CTX(w) ((Sha256Ctx *)(void *)((w) + SHA256_OFF_CTX))\n"
    "#define SHA256_FS(w) ((embed_u32 *)(void *)((w) + SHA256_OFF_STATE))\n"
    "#ifndef PROTOCORE_SHA256_H\n"
)
check("the first region is A", "_OFF_A 0u" in b)
check("the second is B", "_OFF_B (" in b)
# A region macro must read its own offset, and that is the check that counts. The generic macro
# bucket gives the cast and its offset unrelated numbers.
check("the cast for A reads OFF_A", "_A(v1) ((" in b and "+ " in b and "_OFF_A))" in b)
check("the cast for B reads OFF_B", "_B(v1) ((" in b and "_OFF_B))" in b)

print()
print("three things look like identifiers and are not")
b = blind('static_assert(A <= PROTOCORE_SHA256_BORROW, "PROTOCORE_SHA256_BORROW is short - raise it");\n')
# A build prints this message. A blind form of it turns the diagnostic into nonsense.
check("a string literal is left alone", '"PROTOCORE_SHA256_BORROW is short - raise it"' in b)
check("but the same name in code is blinded", "PROTOCORE_SHA256_BORROW," not in b)

b = blind("#ifndef PROTOCORE_FOO_H\n#define PROTOCORE_FOO_H\n#endif\n")
check("a directive keyword is grammar", b.count("#ifndef") == 1 and b.count("#define") == 1)
check("its operand is still blinded", "PROTOCORE_FOO_H" not in b)

b = blind('#include "crypto/hash/sha256/sha256.h"\nSha256V.ok = PROTO_TRUE;\n')
check("an include path is a location, not a claim", '#include "crypto/hash/sha256/sha256.h"' in b)
check("and the name in code is still blinded", "Sha256V.ok" not in b)
check("the shape's fixed vocabulary survives", "PROTO_TRUE" in b and ".ok = " in b)

print()
print("one table serves a whole run, and thus a name in two files stays the same")
bl = RC.Blinder(set())
h = bl.whole("extern FooVars FooV;\n")
c = bl.whole("FooVars FooV;\nvoid f(void) { FooV.ok = PROTO_TRUE; }\n")
name = h.split("extern ")[1].split("Vars")[0]
check("the header and the source agree on the name", ("%sV." % name) in c)

print()
print("what is not this project's to rename")
b = blind("size_t n = strlen(s); memcpy(dst, src, n);\n")
check("a standard function keeps its name", "strlen(" in b and "memcpy(" in b)
check("a standard type keeps its name", "size_t " in b)

print()
print("the other buckets")
bl = RC.Blinder({"kept_name"})
b = bl.whole("PROTOCORE_ENABLE_FOO kept_name Widget lower UPPER_NAME FOO_OFF_X FOO_X FOO_Y_ FOO PROTOCORE_ENABLE_FOO\n")
check("a feature flag keeps its prefix", b.startswith("PROTOCORE_ENABLE_X1 "))
check("a name in keep stays", " kept_name " in b)
check("a type, a variable and a macro take their buckets", " T1 v1 M1 " in b)
check("a cast beside its offset takes the letter of the offset", "X1_OFF_A X1_A " in b)
check("a region part can end in an underscore", " X1_B " in b)
check("the bare object takes its stem", " X1 PROTOCORE_ENABLE_X1\n" in b)
check("the legend pairs each generic name with its real name", ("v1", "lower") in bl.legend())
b = RC.Blinder(set()).whole(
    "// (*const e)(embed_u8 *restrict work)\n"
    "void (*const go)(embed_u8 *restrict work);\n"
    "void (*const go)(embed_u8 *restrict work);\n"
    "void (*const work)(embed_u8 *restrict work);\n"
    "// #define NOTE(w) (w + A_OFF_B)\n"
    "#define PLAIN(w) (w)\n"
    "#define work(w) (w + A_OFF_B)\n"
    "#define TWICE(w) (w + A_OFF_B)\n"
    "#define TWICE(w) (w + A_OFF_B)\n"
)
check("an entry is an entry once", b.count("(*const e1)") == 2 and "e2" not in b)
check("a region macro with no offset is a plain macro", "PLAIN" not in b)
check("a region macro takes the letter of its offset", b.count("X1_A(") == 2)


def put(rel, text):
    path = os.path.join(WORK, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = RC.main(list(argv))
    return code, out.getvalue(), err.getvalue()


print()
print("the files and the program")
shutil.rmtree(WORK, ignore_errors=True)
RC.ROOT = WORK
put("mod/foo.h", "// Copyright x\n/** @brief The foo. */\nextern FooNs Foo;\n")
FOO_C = (
    '// a "note"\n'
    "int foo_value = 1; // the value\n"
    "/* lead */ int lead = 2;\n"
    "const char *u = \"//not a claim\"; const char e = '\\''; // x\n"
    "/* the end */\n"
    "\n\n\n\n"
    "int z;\n"
    "// tail"
)
put("mod/foo.c", FOO_C)
put("mod/unity_runner.c", "int runner;\n")
put("mod/notes.txt", "a note\n")
put("lone/bar.h", "int bar;\n")
put("other.c", "int other;\n")
check(
    "a header pairs with its source",
    RC.paths("mod/foo.h") == [os.path.join(WORK, "mod", "foo.h"), os.path.join(WORK, "mod", "foo.c")],
)
check("a header alone stands alone", RC.paths("lone/bar.h") == [os.path.join(WORK, "lone", "bar.h")])
check("a directory gives its C files", [os.path.basename(p) for p in RC.paths("mod")] == ["foo.c", "foo.h"])
check("a source stands alone", RC.paths("other.c") == [os.path.join(WORK, "other.c")])
check("a missing path gives nothing", RC.paths("absent.c") == [] and RC.paths("absent.h") == [])

code, out, err = run("code", "mod/foo.h")
check(
    "code strips each comment",
    code == 0 and "### mod/foo.h" in out and "Copyright" not in out and "int foo_value = 1;" in out,
)
code, out, err = run("mod/foo.c")
check("code is the default mode", code == 0 and "### mod/foo.c" in out)
code, out, err = run("claims", "mod/foo.c")
claims = [row for row in out.split("\n") if row.startswith(("[", "     ->"))]
check(
    "claims pairs each comment with its subject",
    claims
    == [
        '[1] // a "note"',
        "     -> int foo_value = 1; // the value",
        "[2] // the value",
        "     -> int foo_value = 1; // the value",
        "[3] /* lead */",
        "     -> /* lead */ int lead = 2;",
        "[5] /* the end */",
        "[11] // tail",
    ],
)
code, out, err = run("blind", "mod/foo.c", "--keep", "foo_value, ,s")
check("blind keeps a kept name", "int foo_value = 1;" in out and "No legend written" in out)
legend = os.path.join(WORK, "legend.txt")
code, out, err = run("blind", "mod", "--legend", legend)
with open(legend, encoding="utf-8") as fh:
    check("blind writes the legend to a file", code == 0 and "-> %s." % legend in out and "foo_value" in fh.read())
check("the legend is not printed", "foo_value" not in out)
check("no path prints the usage", run("blind")[0] == 2 and "Usage:" in run("blind")[1])
check("an unknown flag is refused", run("code", "-x", "mod")[:1] == (2,) and "unknown flag -x" in run("-x")[2])
check("a flag with no value is refused", run("blind", "mod", "--legend") == (2, "", "--legend needs a value\n"))
check("a path with nothing to read fails", run("claims", "absent") == (1, "", "nothing to read at: absent\n"))
check("the mode word is not a path", "nothing to read at: absent\n" == run("code", "absent")[2])
# As a program, the tool reads each path from the directory that it runs in.
old, exit_code = sys.argv, None
sys.argv = ["readclean.py", "code", os.path.relpath(os.path.join(WORK, "other.c"))]
try:
    with contextlib.redirect_stdout(io.StringIO()):
        runpy.run_path(RC.__file__, run_name="__main__")
except SystemExit as stop:
    exit_code = stop.code
finally:
    sys.argv = old
check("it runs as a program", exit_code == 0)

print()
print("FAILURES: %d" % FAIL)
sys.exit(1 if FAIL else 0)
