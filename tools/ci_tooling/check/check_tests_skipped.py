#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Finds each test that skips itself in every build.

A case can skip itself in a build that has no code for it. Another build must then run it. A case that no build runs
proves nothing, and the count of the tests has it as a pass. The report of the whole run names the status of each case
in each environment. Thus this check runs after the report is complete.

    python -m tools.ci_tooling.check.check_tests_skipped [test/TEST_REPORT.md]
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
REPORT = os.path.join(ROOT, "test", "TEST_REPORT.md")
HEAD = re.compile(r"^## (\w+) - (\w+) - ")
ROW = re.compile(r"^\|\s*\d+ \|\s*`(\w+)`\s*\|\s*(\S+)\s*\|")
SKIPPED = "\u26a0\ufe0f"


def read(text):
    """(suite, test) -> {environment: whether the case ran there}, from the text of the report."""
    cases, suite, env = {}, None, None
    for line in text.splitlines():
        head = HEAD.match(line)
        if head:
            suite, env = head.groups()
            continue
        row = ROW.match(line)
        if row and suite:
            cases.setdefault((suite, row.group(1)), {})[env] = row.group(2) != SKIPPED
    return cases


def never_ran(cases):
    """The cases with no build that ran them, each with its environments."""
    return sorted((suite, test, sorted(envs)) for (suite, test), envs in cases.items() if not any(envs.values()))


def main(argv):
    with open(argv[0] if argv else REPORT, encoding="utf-8") as handle:
        cases = read(handle.read())
    if not cases:
        print("check_tests_skipped: FAIL\n  the report has no case, thus this check read nothing")
        return 1
    found = never_ran(cases)
    if found:
        print("check_tests_skipped: FAIL\n  no build runs these cases:")
        for suite, test, envs in found:
            print(f"    {suite}: {test} ({', '.join(envs)})")
        return 1
    skips = sum(1 for envs in cases.values() if not all(envs.values()))
    print(f"check_tests_skipped: OK - {len(cases)} cases, and another build runs each of the {skips} that skip")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
