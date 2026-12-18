#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Guard over the files that test/test_matrix.json generates: platformio.ini and test/CMakeLists.txt.

A change to the matrix must come with the two files that the generators write from it. The Test & Analyze workflow
runs `test/harness.py env gen --check` before it builds, and fails on a stale platformio.ini. This guard runs that
check and `tools/harness.py build cmake --check`. Thus `ci.py check` finds a stale file before the push.

    python -m tools.ci_tooling.check.check_matrix_outputs

The exit status is 0 when both files match the matrix, and 1 when one does not.
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]

# Each generator in its --check form. Each one writes nothing, and exits 1 when its file is stale.
CHECKS = (
    ("platformio.ini", ["test/harness.py", "env", "gen", "--check"], "python test/harness.py env gen"),
    ("test/CMakeLists.txt", ["tools/harness.py", "build", "cmake", "--check"], "python tools/harness.py build cmake"),
)


def main(argv):
    del argv
    stale = []
    for name, command, fix in CHECKS:
        run = subprocess.run([sys.executable, *command], cwd=ROOT, capture_output=True, text=True)
        if run.returncode != 0:
            stale.append(f"  {name} does not match test/test_matrix.json; run: {fix}")
    if stale:
        print("check_matrix_outputs: FAIL")
        print("\n".join(stale))
        return 1
    print("check_matrix_outputs: OK - platformio.ini and test/CMakeLists.txt match the matrix")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
