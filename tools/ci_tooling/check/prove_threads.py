#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Runs the test programs that have threads under the thread sanitizer, and proves that it finds a race.

Each program must have the calls of the sanitizer, and must end with no report. Then a race goes into the adapter of
idemIP, and its program must stop with a report. The file then has its text again.

    python -m tools.ci_tooling.check.prove_threads build/threads
"""

import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
PROGRAMS = ("env/native_concurrency", "env/native_idemip_net_tasks")
SOURCE = "src/ports/idemip/idemip_net.c"
# The handle of the caller, and the same handle out of the call behind its end.
GOOD = "protocore_platform_task_notify(caller);"
RACE = "protocore_platform_task_notify((protocore_platform_task)call->caller);"
REPORT = "WARNING: ThreadSanitizer: data race"
TRIES = 5


def run(build, program):
    """The exit code and the output of one program, after its build. It stops with no sanitizer in the program."""
    made = subprocess.run(["ninja", "-C", build, program], stdin=subprocess.DEVNULL, capture_output=True, check=False)
    if made.returncode != 0:
        raise SystemExit("the program does not build:\n" + made.stdout.decode("utf-8", "replace")[-1500:])
    path = os.path.join(build, program)
    with open(path, "rb") as handle:
        if b"__tsan_write" not in handle.read():
            raise SystemExit(f"{program} has no thread sanitizer")
    done = subprocess.run(
        [path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600, check=False
    )
    return done.returncode, done.stdout.decode("utf-8", "replace")


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    build = os.path.abspath(argv[0])
    path = os.path.join(ROOT, *SOURCE.split("/"))
    with open(path, encoding="utf-8", newline="") as handle:
        text = handle.read()
    if text.count(GOOD) != 1:
        raise SystemExit(f"{SOURCE} does not have the place of the race one time")
    for program in PROGRAMS:
        code, said = run(build, program)
        if code != 0 or REPORT in said:
            print(said[-3000:])
            print(f"FAIL {program}")
            return 1
        print(f"good  {program}")
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text.replace(GOOD, RACE))
        # The two threads must meet in some hundred nanoseconds. Thus the program gets more tries than one.
        found = any(REPORT in run(build, PROGRAMS[1])[1] for _ in range(TRIES))
    finally:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    print("found  a read of a call behind its end" if found else "MISSED a read of a call behind its end")
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
