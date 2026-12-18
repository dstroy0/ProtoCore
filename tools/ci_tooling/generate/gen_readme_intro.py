#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the root README.md intro blocks that must not be hand-maintained.

gen_readme_sections.py is a different tool. It owns **docs/README.md**, the first
page of the docs. This one owns the **root README.md**, and only two regions of it:

  QUICK START     the minimal server, copied verbatim from a real sketch
  PROJECT STATUS  measured verification state, from committed artifacts

Why a generator writes these two:

QUICK START shows the API on the README page. A copy by hand is a second copy of
the API to keep in step, and hand-copied code moves away from the API. Thus the
block is a copy of examples/Foundation/Basic/Basic.ino, which CI compiles as a
whole file. When the API changes, the sketch does not compile, and the README
changes in the same commit.

PROJECT STATUS gives the numbers of the committed coverage report and test
report. A progress claim that a person writes is wrong soon after, in either
direction.

Usage:  python -m tools.ci_tooling.generate.gen_readme_intro [--check]
"""

import os
import re
import sys

from tools.ci_tooling.lib import doc_region as dr

README_MD = "README.md"

ROOT = dr.repo_root(__file__)
README = os.path.join(ROOT, README_MD)
SKETCH = os.path.join(ROOT, "examples/Foundation/Basic/Basic.ino")
COVERAGE = os.path.join(ROOT, "test/coverage.xml")
REPORT = os.path.join(ROOT, "test/TEST_REPORT.md")


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


# ------------------------------------------------------------------ quick start


def render_quick_start():
    """The sketch, minus its license header and @file doc block.

    The block copies all else byte for byte. It is the compiled file itself, and
    it does not paraphrase the file.
    """
    src = read(SKETCH)
    if not src:
        raise SystemExit(f"gen_readme_intro: cannot read {SKETCH}")

    # Drop the two-line SPDX header and the /** @file ... */ block. Both are
    # records of the repo, and the block does not teach them.
    src = re.sub(r"\A(?://[^\n]*\n)+\s*", "", src)
    src = re.sub(r"\A/\*\*.*?\*/\s*", "", src, flags=re.S)
    src = src.strip("\n")

    # Without this check, a marker that is not there or a symbol with a new name gives
    # a block that looks correct and teaches nothing. The check stops the run.
    #
    # These are the four things that the quick start must SHOW: include the header, register a
    # route, start the server, and pump it. The free functions that do them name them here.
    for needed in ("#include", "on_http(", "begin_http(", "handle()"):
        if needed not in src:
            raise SystemExit(
                f"gen_readme_intro: {SKETCH} no longer contains {needed!r}; "
                "refusing to emit a misleading quick start"
            )

    rel = os.path.relpath(SKETCH, ROOT).replace(os.sep, "/")
    return (
        f"> This is a verbatim copy of [`{rel}`]({rel}), and CI builds that sketch. "
        "If the API changes, that sketch fails to build and this block changes with it.\n"
        "\n"
        "```cpp\n" + src + "\n```\n"
        "\n"
        "Set `SSID` / `PASSWORD`, flash, and open Serial at 115200 for the IP. "
        "Full walkthrough: [`examples/Foundation/Basic`](examples/Foundation/Basic/README.md)."
    )


# ---------------------------------------------------------------- project status


def coverage_numbers():
    """(line_pct, branch_pct, files) from the committed SonarQube coverage report."""
    s = read(COVERAGE)
    if not s:
        return None
    total = len(re.findall(r"<lineToCover ", s))
    covered = len(re.findall(r'covered="true"', s))
    btot = sum(int(n) for n in re.findall(r'branchesToCover="(\d+)"', s))
    bcov = sum(int(n) for n in re.findall(r'coveredBranches="(\d+)"', s))
    files = len(re.findall(r"<file path=", s))
    if not total:
        return None
    return (
        100.0 * covered / total,
        (100.0 * bcov / btot) if btot else None,
        files,
    )


PASSED_TAIL = re.compile(r"\s+passed")


def test_numbers():
    """(tests_passed, env_count) from the generated test report."""
    s = read(REPORT)
    # The first run of digits with "passed" after it, and only space between.
    passed = next((m for m in re.finditer(r"\d+", s) if PASSED_TAIL.match(s, m.end())), None)
    # The report can say "over N native envs" or "over N auto-discovered native envs".
    envs = re.search(r"over\s+(\d+)\s+(?:auto-discovered\s+)?native envs", s)
    return (int(passed.group(0)) if passed else None, int(envs.group(1)) if envs else None)


def render_status():
    cov = coverage_numbers()
    passed, envs = test_numbers()
    out = []

    rows = []
    if passed is not None and envs is not None:
        rows.append(("Host test suite", f"**{passed:,} tests** pass across {envs} native environments"))
    if cov:
        line, branch, files = cov
        val = f"**{line:.1f}% line**"
        if branch is not None:
            val += f", **{branch:.1f}% branch**"
        rows.append(("Measured coverage", f"{val} over {files} instrumented files"))
    rows.append(("External audit", "**none** - no third party has reviewed this library"))

    out.append("| | |")
    out.append("| --- | --- |")
    for k, v in rows:
        out.append(f"| {k} | {v} |")

    out.append("")
    out.append(
        "CI measures the coverage over all of `src/`, and it excludes nothing. The numbers come from "
        "`test/coverage.xml` and `test/TEST_REPORT.md`, and CI writes both files."
    )
    return "\n".join(out)


# -------------------------------------------------------------------- injection

TOOL = dr.tool_id(__file__)
REGIONS = {
    dr.Region(README_MD, "QUICK START", TOOL): render_quick_start,
    dr.Region(README_MD, "PROJECT STATUS", TOOL): render_status,
}


def main():
    check = "--check" in sys.argv[1:]
    return dr.apply(README, {r: fn() for r, fn in REGIONS.items()}, check=check)


if __name__ == "__main__":
    sys.exit(main())
