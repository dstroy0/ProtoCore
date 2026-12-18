#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Coverage from the CMake build: configure instrumented, run ctest, gcovr, union.

CMake builds and runs the suite, and this script measures that same build.

docs-check: quoting
    cmake -S test -B build/cov  -DCMAKE_C_FLAGS="--coverage -O0 -fprofile-update=atomic"
    ctest --test-dir build/cov
    gcovr per env directory -> coverage_reports/<env>.json
    gcovr --add-tracefile   -> test/coverage.xml   (SonarQube generic)
docs-check: end quoting

The script runs gcovr one time for each env, and not one time over the whole tree. One gcovr over the
objects of each env cannot tell which env ran which line. Also, one env that stops takes the whole report
with it. A union of the tracefiles of each env loses only the env that failed.

docs-check: quoting
Usage:
    python -m tools.ci_tooling.coverage.cmake_coverage                # configure, build, run, report
    python -m tools.ci_tooling.coverage.cmake_coverage --report-only  # gcovr over an existing build
    python -m tools.ci_tooling.coverage.cmake_coverage --envs native_mnt native_arena
docs-check: end quoting
"""

import argparse
import glob
import os
import shutil
import subprocess
import sys

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
BUILD = os.path.join(ROOT, "build", "cov")
REPORTS = os.path.join(ROOT, "coverage_reports")
OUT = os.path.join(ROOT, "test", "coverage.xml")

# gcov and ThreadSanitizer do not mix: tsan replaces the runtime that writes the counters.
SKIP = {"native_tsan"}


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=kw.pop("cwd", ROOT), **kw)


def configure(cc):
    os.makedirs(BUILD, exist_ok=True)
    args = [
        "cmake",
        "-S",
        os.path.join(ROOT, "test"),
        "-B",
        BUILD,
        "-G",
        "Ninja",
        "-DCMAKE_BUILD_TYPE=Debug",
        # -O0 maps each line to its statement. At -O1 the optimizer folds and moves code. A report
        # over folded lines then shows a branch with no run, where the branch no longer exists.
        # An atomic update keeps the counts of threaded tests. Without it, gcovr reads some counts as negative.
        "-DCMAKE_C_FLAGS=--coverage -O0 -fprofile-update=atomic",
        "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
    ]
    if cc:
        args.append("-DCMAKE_C_COMPILER=%s" % cc)
    return run(args, capture_output=True, text=True).returncode


def env_targets():
    """Every ctest name in the instrumented build."""
    r = run(["ctest", "--test-dir", BUILD, "-N"], capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        if ":" in line and "Test #" in line:
            out.append(line.split(":", 1)[1].strip())
    return [e for e in out if e not in SKIP]


def gcovr_env(env):
    """One env's tracefile, from the object directory CMake gave that target."""
    d = os.path.join(BUILD, "CMakeFiles", "%s.dir" % env)
    if not os.path.isdir(d):
        return False
    out = os.path.join(REPORTS, "%s.json" % env)
    r = run(
        ["gcovr", "--root", ".", "--filter", "src/.*", "--gcov-ignore-parse-errors", "--json", out, d],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0 and os.path.exists(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--envs", nargs="*", help="subset (default: every test in the build)")
    ap.add_argument("--report-only", action="store_true", help="skip configure/build/run")
    ap.add_argument("--jobs", default=str(os.cpu_count() or 4))
    ap.add_argument("--cc", default=os.environ.get("CC"), help="C compiler for the instrumented build")
    a = ap.parse_args()

    if not shutil.which("gcovr"):
        sys.exit("gcovr not on PATH")

    if not a.report_only:
        if configure(a.cc) != 0:
            sys.exit("configure failed for %s" % BUILD)
        if run(["cmake", "--build", BUILD, "-j", a.jobs, "--", "-k", "0"]).returncode != 0:
            print("build reported failures; measuring what did build", file=sys.stderr)
        # A test can fail. Its counters still go to disk, and the report still uses them.
        run(["ctest", "--test-dir", BUILD, "-j", a.jobs, "--output-on-failure"], stdout=subprocess.DEVNULL)

    os.makedirs(REPORTS, exist_ok=True)
    for f in glob.glob(os.path.join(REPORTS, "*.json")):
        os.remove(f)

    envs = a.envs or env_targets()
    ok, bad = 0, []
    for n, e in enumerate(envs, 1):
        if gcovr_env(e):
            ok += 1
        else:
            bad.append(e)
        if n % 50 == 0:
            print("  %d/%d" % (n, len(envs)), file=sys.stderr)
    print("gcovr: %d env(s) measured, %d without coverage data" % (ok, len(bad)), file=sys.stderr)
    if bad:
        print("  no data: %s" % ", ".join(sorted(bad)[:8]), file=sys.stderr)

    if not ok:
        sys.exit("no tracefiles; nothing to union")

    # The union needs --merge-mode-functions=separate. Without it, gcovr stops with status 64 and
    # writes no report.
    #
    # Some names under src/ have two definitions in one file, under the two arms of a conditional.
    # Examples are the pairs of a hardware path and a software path, such as sha256_block. The matrix
    # runs both arms. Thus the union sees one name at two line numbers, and the default merge mode
    # refuses it. The `separate` mode keeps the two functions apart.
    r = run(
        [
            "gcovr",
            "--add-tracefile",
            os.path.join(REPORTS, "*.json"),
            "--merge-mode-functions",
            "separate",
            "--sonarqube",
            OUT,
        ],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        sys.exit("union failed: %s" % r.stderr.strip()[:400])

    run([sys.executable, "-m", "tools.ci_tooling.coverage.dedupe_sonar_cov", OUT])
    print("wrote %s" % os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
