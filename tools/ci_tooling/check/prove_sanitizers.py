#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of the build with the sanitizers: a test program stops at a defect of each kind, and says why.

A check that cannot fail proves nothing. Thus one defect after the other goes into the parser of HTTP/1.1, and its test
program must stop with the report of that kind. The program must pass before the first defect and after the last one.
The file then has its text again.

    python -m tools.ci_tooling.check.prove_sanitizers build/sanitize
"""

import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
SOURCE = "src/network_drivers/presentation/http/http_parser/http_parser.c"
PROGRAM = "env/native_http_parser"
ANCHOR = "void protocore_http_parser_reset(const embed_u8 *work, HttpReq *req)\n{\n"

# Each defect: what it is, its lines, and the words of the report.
DEFECTS = (
    (
        "a write past an array",
        "    volatile embed_u8 planted[4];\n    volatile embed_word far = 4u;\n    planted[far] = 1u;\n",
        ("stack-buffer-overflow", "index 4 out of bounds"),
    ),
    (
        "a copy of MMgr past its destination",
        "    static embed_u8 planted[4];\n"
        "    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = planted, .src = kCharClass, .bytes = 5u);\n",
        ("global-buffer-overflow",),
    ),
    (
        "a compare of MMgr past its last word",
        '    (void)EMBED_CALL(memor.cmp, MemoriaCfg, .src = kCharClass, .other = "abcde", .bytes = 5u);\n',
        ("global-buffer-overflow",),
    ),
    (
        "a signed sum that overflows",
        "    volatile embed_i32 planted = 2147483647;\n    planted = planted + 1;\n",
        ("signed integer overflow",),
    ),
)


def run(build):
    """The exit code and the output of the build and of the program."""
    made = subprocess.run(["ninja", "-C", build, PROGRAM], stdin=subprocess.DEVNULL, capture_output=True, check=False)
    if made.returncode != 0:
        raise SystemExit("the program does not build:\n" + made.stdout.decode("utf-8", "replace")[-1500:])
    done = subprocess.run(
        [os.path.join(build, PROGRAM)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    return done.returncode, done.stdout.decode("utf-8", "replace")


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    build = os.path.abspath(argv[0])
    path = os.path.join(ROOT, *SOURCE.split("/"))
    with open(path, encoding="utf-8", newline="") as handle:
        text = handle.read()
    if text.count(ANCHOR) != 1:
        raise SystemExit(f"{SOURCE} does not have the place of the defects one time")
    missed = []
    try:
        code, said = run(build)
        if code != 0:
            raise SystemExit("the program does not pass with no defect:\n" + said[-1500:])
        for name, lines, reports in DEFECTS:
            with open(path, "w", encoding="utf-8", newline="") as handle:
                handle.write(text.replace(ANCHOR, ANCHOR + lines))
            code, said = run(build)
            found = code != 0 and any(report in said for report in reports)
            print(f"{'found ' if found else 'MISSED'} {name}")
            if not found:
                missed.append(name)
    finally:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    code, _ = run(build)
    if code != 0:
        missed.append("the program with its own text")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
