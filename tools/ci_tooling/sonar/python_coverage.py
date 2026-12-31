"""Runs the tests of the Python tools under coverage.py, and writes the report that the SonarCloud scan reads.

Usage: python tools/ci_tooling/sonar/python_coverage.py

Each test is a script under tools/ or test/verify/ with the name test_*.py or *_test.py. It prints its checks, and it
exits with 1 when a check fails. The [tool.coverage] tables of pyproject.toml hold the settings of coverage.py. The report goes to
build/python_coverage.xml. The script writes the report first, and then it exits with 1 when a test failed.
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
REPORT = ROOT / "build" / "python_coverage.xml"


def tool_tests():
    """The test scripts, in path order."""
    places = ("tools/**/test_*.py", "tools/**/*_test.py", "test/verify/test_*.py")
    found = {path for place in places for path in ROOT.glob(place)}
    return sorted(path for path in found if "__pycache__" not in path.parts)


def main():
    coverage = [sys.executable, "-m", "coverage"]
    (ROOT / "build" / "pycov").mkdir(parents=True, exist_ok=True)
    tests = tool_tests()
    failed = []
    for test in tests:
        name = test.relative_to(ROOT).as_posix()
        result = subprocess.run(coverage + ["run", name], cwd=ROOT, capture_output=True, text=True)
        print(("ok   " if result.returncode == 0 else "FAIL ") + name)
        if result.returncode:
            failed.append(name)
            print(result.stdout[-4000:] + result.stderr[-4000:])
    subprocess.run(coverage + ["combine"], cwd=ROOT, check=True)
    subprocess.run(coverage + ["xml", "-o", str(REPORT)], cwd=ROOT, check=True)
    print(f"{len(failed)} of {len(tests)} test(s) failed; report {REPORT.relative_to(ROOT).as_posix()}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
