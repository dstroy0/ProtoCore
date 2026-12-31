"""Keeps the findings of a CodeQL scan that are in our own files.

Usage: python tools/ci_tooling/check/own_findings.py FOLDER

The build that CodeQL traces also compiles the dependencies and the files that the build writes. The paths-ignore list of
CodeQL has no effect on a language that a build compiles. Thus this script reads each .sarif file of FOLDER. It drops
a finding when git does not track its file, or when its file is under deps/. A finding with no file stays.

The script exits with 1 when FOLDER has no .sarif file, because a scan with no report is not a clean scan.
"""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]


def own_files():
    """The files that git tracks in this repository, without the dependencies."""
    listing = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return {name for name in listing.split("\0") if name and not name.startswith("deps/")}


def file_of(finding):
    """The path of the first location of a finding, or None when it has no location."""
    for place in finding.get("locations", []):
        uri = place.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
        if uri:
            return uri
    return None


def keep_own(report, own):
    """Drops the findings of other files from @p report. Gives (the number that stays, the number that went)."""
    kept = dropped = 0
    for run in report.get("runs", []):
        findings = run.get("results", [])
        run["results"] = [one for one in findings if file_of(one) is None or file_of(one) in own]
        kept += len(run["results"])
        dropped += len(findings) - len(run["results"])
    return kept, dropped


def main(argv):
    if len(argv) != 1:
        print(__doc__)
        return 2
    reports = sorted(pathlib.Path(argv[0]).glob("*.sarif"))
    if not reports:
        print(f"own_findings: {argv[0]} has no .sarif file")
        return 1
    own = own_files()
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        kept, dropped = keep_own(report, own)
        path.write_text(json.dumps(report), encoding="utf-8")
        print(f"own_findings: {path.name}: {kept} findings in our files, {dropped} in other files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
