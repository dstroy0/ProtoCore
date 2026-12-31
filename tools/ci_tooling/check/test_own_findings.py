"""Tests of own_findings.py: which findings of a scan stay in its report."""

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_findings  # noqa: E402 - the folder of the script is on the path now


def finding(uri):
    return {"ruleId": "cpp/x", "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}


class OwnFindings(unittest.TestCase):
    def run_main(self, *words):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            status = own_findings.main(list(words))
        return status, said.getvalue()

    def test_the_list_has_our_files_and_no_dependency(self):
        own = own_findings.own_files()
        self.assertIn("src/protocore.h", own)
        self.assertEqual([name for name in own if name.startswith("deps/")], [])

    def test_a_finding_of_another_file_goes(self):
        report = {"runs": [{"results": [finding("src/a.c"), finding("deps/b.c"), finding("test/unity_runner.c")]}, {}]}
        self.assertEqual(own_findings.keep_own(report, {"src/a.c"}), (1, 2))
        self.assertEqual(report["runs"][0]["results"], [finding("src/a.c")])

    def test_a_finding_with_no_file_stays(self):
        bare = [{"ruleId": "cpp/y"}, {"ruleId": "cpp/z", "locations": [{}]}]
        self.assertEqual(own_findings.keep_own({"runs": [{"results": bare}]}, set()), (2, 0))

    def test_the_script_writes_the_report_again(self):
        with tempfile.TemporaryDirectory(dir=own_findings.ROOT / "build") as folder:
            path = pathlib.Path(folder) / "cpp.sarif"
            path.write_text(
                json.dumps({"runs": [{"results": [finding("src/protocore.h"), finding("deps/MMgr/a.c")]}]}),
                encoding="utf-8",
            )
            status, said = self.run_main(folder)
            self.assertEqual(status, 0)
            self.assertIn("1 findings in our files, 1 in other files", said)
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8")), {"runs": [{"results": [finding("src/protocore.h")]}]}
            )

    def test_a_folder_with_no_report_is_an_error(self):
        with tempfile.TemporaryDirectory(dir=own_findings.ROOT / "build") as folder:
            self.assertEqual(self.run_main(folder)[0], 1)

    def test_a_call_with_no_folder_prints_the_usage(self):
        status, said = self.run_main()
        self.assertEqual(status, 2)
        self.assertIn("Usage", said)


if __name__ == "__main__":
    unittest.main()
