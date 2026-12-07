"""Self-test for nsmap.py: what its call pattern matches, and the two things it must not do twice.

A dotted key meets its own output on the next pass, and the tool must not report it as an arity
mismatch. A rewrite restarts the scan, and the tool must report each refused call one time only.
The test files go in the build folder of the repository.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from nsmap import R, call_pattern, convert, main  # noqa: E402

WORK = os.path.join(R, "build", "test_nsmap")
shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(WORK)

FAIL = 0


def check(name, got, want):
    global FAIL
    ok = got == want
    print(("  ok   " if ok else "  FAIL ") + name)
    if not ok:
        print("         got  %r" % (got,))
        print("         want %r" % (want,))
        FAIL += 1


def run(src, spec):
    """Convert a file in the build folder and return (text, rewritten, skipped)."""
    p = os.path.join(WORK, "case.c")
    io.open(p, "w", encoding="utf-8", newline="").write(src)
    n, skipped = convert(p, spec, dry=False)
    return io.open(p, encoding="utf-8").read(), n, skipped


FLAT = {
    "object": "Coap",
    "ctx": "Coap.internal",
    "entries": {"protocore_coap_reset": {"entry": "reset", "members": [], "result": "ok"}},
}

DOTTED = {
    "object": "UdpListener",
    "ctx": "UdpListener.internal",
    "entries": {"UdpListener.poll": {"entry": "poll", "members": [], "result": "ok"}},
}

print("call_pattern: a flat key is not the tail of a member access")
check(
    "the flat key matches on its own",
    call_pattern(["protocore_coap_reset"]).search("    protocore_coap_reset();") is not None,
    True,
)
check(
    "the flat key does not match Other.protocore_coap_reset",
    call_pattern(["protocore_coap_reset"]).search("    Other.protocore_coap_reset();") is not None,
    False,
)
check(
    "a dotted key matches the member access it names",
    call_pattern(["UdpListener.poll"]).search("    UdpListener.poll();") is not None,
    True,
)

print("convert: a dotted key does not reconvert its own output")
out, n, skipped = run("void f(void)\n{\n    UdpListener.poll();\n    UdpListener.poll();\n}\n", DOTTED)
check("both calls convert", n, 2)
check("nothing is left for hand conversion", skipped, [])
check(
    "the output is the converted form, once",
    out,
    "void f(void)\n{\n    UdpListener.poll(UdpListener.internal);\n    UdpListener.poll(UdpListener.internal);\n}\n",
)

print("convert: a refusal is reported once, not once per restart")
src = (
    "void f(void)\n{\n"
    "    protocore_coap_reset();\n"
    "    while (protocore_coap_reset())\n    {\n        break;\n    }\n"
    "    protocore_coap_reset();\n"
    "}\n"
)
out, n, skipped = run(src, FLAT)
check("the two plain calls convert", n, 2)
check("the loop condition is refused once", len(skipped), 1)
check("and it names the line it is on", skipped[0][0], 4)

print("convert: an argument count the map does not state is reported, not guessed")
out, n, skipped = run("void f(void)\n{\n    protocore_coap_reset(1, 2);\n}\n", FLAT)
check("nothing was rewritten", n, 0)
check("and it says what it saw", skipped, [(3, "takes 2 args, the map states 0")])

print("convert: what is not a call")
out, n, skipped = run("void f(void)\n{\n    other();\n}\n", FLAT)
check("a file with no call is left alone", (n, skipped), (0, []))
src = "void f(void)\n{\n    // protocore_coap_reset() in a comment\n    protocore_coap_reset();\n}\n"
out, n, skipped = run(src, FLAT)
check("a name in a comment stays, and the call converts", n, 1)
check("the comment is the same", "// protocore_coap_reset() in a comment" in out, True)
out, n, skipped = run("void protocore_coap_reset(void)\n{\n}\n", FLAT)
check("a definition is reported", skipped, [(1, "definition, not a call")])

print("convert: a seed comes before the arguments")
SEEDED = {
    "object": "Coap",
    "ctx": "Coap.internal",
    "entries": {"protocore_coap_count": {"entry": "count", "members": ["n.k"], "seed": {"n.mode": "1"}}},
}
out, n, skipped = run("void f(void)\n{\n    protocore_coap_count(4);\n}\n", SEEDED)
check("the seed and the argument are staged", out.index("Coap.n.mode = 1;") < out.index("Coap.n.k = 4;"), True)
check("the entry runs on the context", "Coap.count(Coap.internal);" in out, True)


def printed(argv):
    text = io.StringIO()
    with contextlib.redirect_stdout(text):
        value = main(argv)
    return value, text.getvalue()


print("main: the map, the files and the dry run")
spec_path = os.path.join(WORK, "map.json")
target = os.path.join(WORK, "main.c")
relative = "build/test_nsmap/main.c"
io.open(spec_path, "w", encoding="utf-8").write(json.dumps(dict(FLAT, files=[relative])))
io.open(target, "w", encoding="utf-8", newline="").write(
    "void f(void)\n{\n    protocore_coap_reset();\n    protocore_coap_reset(1);\n}\n"
)
value, out = printed([spec_path, "--dry"])
check("the dry run returns 0", value, 0)
check("the dry run names the file", "build/test_nsmap/main.c: 1 rewritten (DRY, nothing written)" in out, True)
check("and the call for the hand", "BY HAND build/test_nsmap/main.c:4  takes 1 args, the map states 0" in out, True)
check("and it writes nothing", "Coap.internal" in io.open(target, encoding="utf-8").read(), False)
value, out = printed([spec_path, target])
check("a real run writes the file", "Coap.internal" in io.open(target, encoding="utf-8").read(), True)
check("and counts the rewrite", "total: 1 rewritten, 1 for hand conversion" in out, True)
value, out = printed([])
check("no argument prints the usage", (value, "nsmap.py <map.json>" in out), (2, True))
script = subprocess.run([sys.executable, os.path.join(HERE, "nsmap.py")], capture_output=True, text=True)
check("the script without an argument exits 2", script.returncode, 2)

print("\nFAILURES: %d" % FAIL)
sys.exit(1 if FAIL else 0)
