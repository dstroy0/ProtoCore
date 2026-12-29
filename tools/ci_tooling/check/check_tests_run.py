#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Each test function of a suite runs.

Most suites have a generated runner, which names each test of the suite. A suite with a main() of its own names its tests
by hand. A test that the main() leaves out compiles, never runs, and the suite passes. This guard names each such test.

    python -m tools.ci_tooling.check.check_tests_run

The exit status is 0 when each test runs, and 1 when one does not.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
TREES = ("test/env", "test/unit")
MAIN = re.compile(r"^int main\(", re.M)
RUN = re.compile(r"\bRUN_TEST\(\s*(\w+)\s*[,)]")
# A test takes no parameter. Thus a helper with a parameter is no test, whatever its name is.
CASE = re.compile(r"^(?:static )?void (test_\w+)\((?:void)?\)\s*\{", re.M)


def suites_of(root):
    """{folder: {path: text}} of the C sources of the suites that git tracks."""
    listed = subprocess.run(["git", "ls-files", *TREES], cwd=root, capture_output=True, text=True, check=True).stdout
    out = {}
    for path in listed.splitlines():
        if path.endswith((".c", ".h", ".inc")):
            text = (root / path).read_text(encoding="utf-8", errors="replace")
            out.setdefault(path.rpartition("/")[0], {})[path] = text
    return out


def not_run(suites):
    """(the count of the suites with a main() of their own, ["PATH: TEST"] of each test that no main() runs)."""
    own, missing = 0, []
    for _, texts in sorted(suites.items()):
        if not any(MAIN.search(text) for text in texts.values()):
            continue
        own += 1
        ran = {name for text in texts.values() for name in RUN.findall(text)}
        missing += [f"{path}: {name}" for path, text in texts.items() for name in CASE.findall(text) if name not in ran]
    return own, missing


def main(argv):
    del argv
    suites = suites_of(ROOT)
    own, missing = not_run(suites)
    if not own:
        print("check_tests_run: FAIL\n  no suite has a main() of its own, thus this guard read nothing")
        return 1
    if missing:
        print("check_tests_run: FAIL\n  no RUN_TEST names these tests:")
        print("\n".join("    " + one for one in missing))
        return 1
    print(f"check_tests_run: OK - {len(suites)} suites, and {own} with a main() of their own run each of their tests")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
