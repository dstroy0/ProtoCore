#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Writes each seed of the fuzz program as one file, for libFuzzer.

The seeds are in SEEDS of test_fuzz_messages.c. Thus the test and the fuzzer start from the same messages.

    python3 test/env/fuzz/seeds.py build/corpus
"""

import ast
import os
import re
import sys

SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_fuzz_messages", "test_fuzz_messages.c")
SEED = re.compile(r"\bSEED\((\d+)u,\s*((?:\"(?:[^\"\\]|\\.)*\"\s*)+)\)")


def seeds(text):
    """The octets of each seed: the number of the parser, and then the message."""
    for which, literals in SEED.findall(text):
        parts = re.findall(r"\"(?:[^\"\\]|\\.)*\"", literals)
        yield bytes([int(which)]) + b"".join(ast.literal_eval("b" + part) for part in parts)


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    with open(SOURCE, encoding="utf-8") as handle:
        found = list(seeds(handle.read()))
    if not found:
        raise SystemExit("the source has no seed")
    os.makedirs(argv[0], exist_ok=True)
    for number, octets in enumerate(found):
        with open(os.path.join(argv[0], f"seed-{number:02d}"), "wb") as out:
            out.write(octets)
    print(len(found), "seeds")


if __name__ == "__main__":
    main(sys.argv[1:])
