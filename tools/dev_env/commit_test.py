"""Tests for commit.py, the commit with a message of several paragraphs.

Usage: python tools/dev_env/commit_test.py

A stand-in replaces subprocess.run. It answers git config from a table and records each other call. Thus no test
runs git or makes a commit.
"""

import contextlib
import io
import os
import runpy
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import commit  # noqa: E402


class Git(object):
    def __init__(self, name="dstroy0 (Douglas Quigg)", email="user@example.com", returncode=0):
        self.config = {"user.name": name, "user.email": email}
        self.returncode = returncode
        self.calls = []

    def __call__(self, arguments, **options):
        self.calls.append((list(arguments), options.get("input")))
        if arguments[:3] == ["git", "config", "--get"]:
            return types.SimpleNamespace(stdout=self.config[arguments[3]] + "\n", returncode=0)
        return types.SimpleNamespace(stdout="", returncode=self.returncode)


@contextlib.contextmanager
def git(**values):
    stand_in = Git(**values)
    old = subprocess.run
    subprocess.run = stand_in
    try:
        yield stand_in
    finally:
        subprocess.run = old


def run_main(*argv, stdout=None):
    old = sys.argv
    sys.argv = ["commit.py"] + list(argv)
    out, err = stdout or io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = commit.main()
    finally:
        sys.argv = old
    return result, out, err.getvalue()


class TheCommitter(unittest.TestCase):
    def test_a_name_that_ends_in_a_part_in_parentheses_loses_it(self):
        with git():
            self.assertEqual(commit.committer(), ("dstroy0", "user@example.com"))

    def test_a_plain_name_or_a_name_with_a_parenthesis_inside_stays(self):
        with git(name="plain"):
            self.assertEqual(commit.committer()[0], "plain")
        with git(name="a (b) c"):
            self.assertEqual(commit.committer()[0], "a (b) c")


class TheMessage(unittest.TestCase):
    def test_prose_wraps_and_a_literal_block_stays(self):
        self.assertEqual(commit.wrap("one  two\nthree"), "one two three")
        self.assertEqual(commit.wrap("text\n    indented  \n"), "text\n    indented")
        self.assertEqual(commit.wrap(""), "")

    def test_the_trailer_comes_once_and_only_with_signoff(self):
        with git():
            text = commit.build(" subject ", ["body"])
            self.assertEqual(text, "subject\n\nbody\n\nSigned-off-by: dstroy0 <user@example.com>\n")
            again = commit.build("subject", ["Signed-off-by: dstroy0 <user@example.com>"])
            self.assertEqual(again.count("Signed-off-by"), 1)
        self.assertEqual(commit.build("subject", [], signoff=False), "subject\n")

    def test_no_name_or_email_refuses(self):
        with git(email=""), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIsNone(commit.build("subject", []))
        self.assertIn("not both set", err.getvalue())


class TheCommandLine(unittest.TestCase):
    def test_an_unknown_flag_and_no_subject_are_refused(self):
        self.assertEqual(run_main("--bogus", "subject")[0], 2)
        result, out, _ = run_main("--dry")
        self.assertEqual(result, 2)
        self.assertIn("commit.py", out.getvalue())

    def test_no_committer_fails(self):
        with git(name=""):
            self.assertEqual(run_main("subject")[0], 1)

    def test_a_dry_run_prints_the_command_and_commits_nothing(self):
        with git() as tools:
            result, out, _ = run_main("--dry", "--amend", "subject", "--dry is a word here", "--", "-a")
        self.assertEqual(result, 0)
        self.assertIn("$ git commit -F - --amend -a", out.getvalue())
        self.assertIn("--dry is a word here", out.getvalue())
        self.assertFalse(any(call[0][:2] == ["git", "commit"] for call in tools.calls))

    def test_a_commit_sends_the_message_down_the_pipe(self):
        kept = io.BytesIO()
        stream = io.TextIOWrapper(kept, encoding="utf-8")
        with git() as tools:
            result, _, _ = run_main("--no-signoff", "subject", "body", stdout=stream)
        stream.detach()
        self.assertEqual(result, 0)
        self.assertEqual(tools.calls[0], (["git", "commit", "-F", "-"], "subject\n\nbody\n"))
        self.assertEqual(tools.calls[1][0][:3], ["git", "--no-pager", "log"])

    def test_a_failed_commit_gives_its_code(self):
        with git(returncode=5):
            self.assertEqual(run_main("--no-signoff", "subject")[0], 5)

    def test_the_script_runs_as_a_program(self):
        old = sys.argv
        sys.argv = ["commit.py", "--dry", "--no-signoff", "subject"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "commit.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
