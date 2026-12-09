"""The kept measurement of an env is used again only while each input of the env is the same.

The test makes its inputs, depfiles and kept files under build/kept_test, and removes them at the end.
"""

import importlib.util
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "test"))
spec = importlib.util.spec_from_file_location("pc_harness", os.path.join(ROOT, "test", "harness.py"))
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)

FAIL = 0
WORK = "build/kept_test"
NAME = "native_kept"


def check(name, cond):
    global FAIL
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        FAIL += 1


def write(rel, text):
    full = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


shutil.rmtree(os.path.join(ROOT, WORK), ignore_errors=True)
H.COV_BUILD = WORK + "/objs"
H.COV_REPORTS = WORK + "/reports"
suite = WORK + "/suite"
entry = {"flags": ["-DONE=1"], "src": ["+<a.c>"], "tests": suite}
H.suite_dirs = lambda e: [os.path.join(ROOT, e["tests"])]

write(WORK + "/src/a.c", "int a;\n")
write(WORK + "/src/a.h", "extern int a;\n")
write(suite + "/test_a.c", "void test_a(void) {}\n")
write(suite + "/vector.txt", "00\n")
write(suite + "/" + H.GENERATED_RUNNER, "int main(void) { return 0; }\n")
# A target with a drive colon, a continuation line, and a path outside the repository.
depfile = "D:/x/objs/a.o: %s/src/a.c \\\n %s/src/a.h \\\n /usr/include/stdio.h\n" % (WORK, WORK)
write(H.COV_BUILD + "/" + NAME + "/a.d", depfile)
write(H.COV_REPORTS + "/" + NAME + ".json", '{"files": []}\n')

inputs = H.env_inputs(NAME, entry)
check("the depfile gives each source and header", {WORK + "/src/a.c", WORK + "/src/a.h"} <= set(inputs))
check("each file of the suite directory is an input", {suite + "/test_a.c", suite + "/vector.txt"} <= set(inputs))
check("the generated runner is not an input", suite + "/" + H.GENERATED_RUNNER not in inputs)
check("a path outside the repository is not an input", not any(path.startswith("/usr") for path in inputs))

keep = os.path.join(ROOT, WORK, "keep")
H.keep_run(keep, NAME, entry, "unity output\n", "toolchain", {})
check("an unchanged env uses its kept output", H.kept_run(keep, NAME, entry, "toolchain", {}) == "unity output\n")
check("another toolchain does not use it", H.kept_run(keep, NAME, entry, "other", {}) is None)
check(
    "another matrix entry does not use it",
    H.kept_run(keep, NAME, dict(entry, flags=["-DONE=2"]), "toolchain", {}) is None,
)

write(WORK + "/src/a.h", "extern int a;\nextern int b;\n")
check("a changed header makes it stale", H.kept_run(keep, NAME, entry, "toolchain", {}) is None)
write(WORK + "/src/a.h", "extern int a;\n")
check("the same text again makes it hold", H.kept_run(keep, NAME, entry, "toolchain", {}) is not None)

write(suite + "/vector.txt", "01\n")
check("a changed data file of the suite makes it stale", H.kept_run(keep, NAME, entry, "toolchain", {}) is None)
write(suite + "/vector.txt", "00\n")

with open(os.path.join(keep, NAME + ".stamp"), encoding="utf-8") as fh:
    recorded = json.load(fh)["inputs"]
check("the stamp records the inputs", recorded == inputs)

os.unlink(os.path.join(keep, NAME + ".json"))
check("a kept run with no tracefile is not used", H.kept_run(keep, NAME, entry, "toolchain", {}) is None)

write(WORK + "/keep/native_gone.out", "x\n")
H.prune_kept(keep, {NAME})
check("an env that left the matrix is pruned", not os.path.exists(os.path.join(keep, "native_gone.out")))
check("an env in the matrix is not pruned", os.path.exists(os.path.join(keep, NAME + ".out")))

shutil.rmtree(os.path.join(ROOT, WORK), ignore_errors=True)
print("%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
