#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for the parts of docs_check that the tree itself does not reach.
#
#   Usage:  python tools/prose/test_docs_check_units.py
#
# Each test gives one module an input that the tree does not hold today, and checks the answer. The tree scan of the
# other tests holds no such input. Thus these paths run only here.

import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import docs_check
from docs_check import (
    changed,
    files,
    generated,
    grammar,
    holes,
    index,
    ledger,
    legal,
    printed,
    punctuation,
    ratchet,
    repository,
    scan,
    ste,
    tier,
    verbatim,
)

WORK = os.path.join(ROOT, "build", "test_docs_check_units")


class TheSmallModules(unittest.TestCase):
    def test_a_path_deeper_than_the_ceiling_has_no_verbatim_root(self):
        deep = os.path.join(WORK, *(["level"] * (verbatim._VERBATIM_CEILING + 2)), "page.md")
        self.assertIsNone(verbatim.verbatim_root(deep))

    def test_a_long_ledger_names_the_sites_that_it_does_not_print(self):
        held = ledger.Ledger()
        for at in range(10):
            held.note("rule", "reason", "page.md:%d" % at)
        report = held.report(displayed=8)
        self.assertEqual("      ... and 2 more", report[-1])
        self.assertEqual(10, held.total())

    def test_a_legal_block_goes_in_the_ledger(self):
        held = ledger.Ledger()
        said = ["# SPDX-License-Identifier: AGPL-3.0-or-later", "", "text"]
        retained = legal.legal_blank(said, path="dir\\page.py", ledger=held)
        self.assertEqual("", retained[0])
        self.assertEqual("text", retained[2])
        self.assertEqual(1, held.total())
        self.assertIn("dir/page.py:1-1", held.report()[1])

    def test_a_second_begin_with_no_end_is_a_complaint(self):
        lines = ["<!-- BEGIN GENERATED (a.py) -->", "one", "<!-- BEGIN GENERATED (b.py) -->", "two"]
        inside, complaints = generated.generated_regions(lines)
        self.assertEqual({2: "a.py", 4: "b.py"}, inside)
        self.assertEqual(1, complaints[0][0])
        self.assertIn("second BEGIN at line 3", complaints[0][1])
        self.assertEqual(3, complaints[1][0])

    def test_no_plain_table_gives_no_rows(self):
        kept = grammar.PLAIN_TABLE
        grammar.PLAIN_TABLE = os.path.join(WORK, "absent.tsv")
        try:
            self.assertEqual([], grammar.plain_rows())
        finally:
            grammar.PLAIN_TABLE = kept

    def test_a_selector_that_names_no_pattern_stops_the_import(self):
        self.assertEqual((), tier.orphans_of({"a": "x"}, ("a",)))
        with self.assertRaises(SystemExit) as stopped:
            tier.orphans_of({"a": "x", "b": "y"}, ("a",))
        self.assertIn("names 1 pattern(s)", str(stopped.exception))

    def test_an_atomic_group_and_a_pattern_with_no_literal(self):
        needing, always = index.literal_index([r"(?>delve)", r"\w+"])
        self.assertEqual([("delve", {r"(?>delve)"})], needing)
        self.assertEqual(frozenset([r"\w+"]), always)


class TheScan(unittest.TestCase):
    def test_a_comment_only_pattern_is_quiet_outside_a_comment(self):
        kept = scan.COMMENT_ONLY
        scan.COMMENT_ONLY = frozenset([r"\btapestry\b"])
        try:
            lines = ["a tapestry of parts"]
            self.assertEqual([], [hit for hit in scan.banned_hits(lines) if hit[1] == r"\btapestry\b"])
            self.assertEqual(
                1, len([hit for hit in scan.banned_hits(lines, comments=True) if hit[1] == r"\btapestry\b"])
            )
        finally:
            scan.COMMENT_ONLY = kept

    def test_a_passage_about_a_convention_goes_in_the_ledger(self):
        held = ledger.Ledger()
        lines = ["British English writes neighbour for the word."]
        self.assertEqual([], list(scan.banned_hits(lines, path="page.md", ledger=held)))
        self.assertGreater(held.total(), 0)
        self.assertEqual([], list(scan.banned_hits(lines, path="page.md")))

    def test_a_grammar_pattern_has_its_own_corpus(self):
        rate, corpus = scan.measured(docs_check.ISMS[0])
        self.assertEqual(grammar.GRAMMAR_RATE[docs_check.ISMS[0]], rate)
        self.assertEqual(grammar.GRAMMAR_CORPUS, corpus)

    def test_a_word_with_no_measured_rate(self):
        found = scan.banned_tokens(["a tapestry of parts"])
        self.assertTrue(any("not seen in" in note for _, note in found))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def git(where, *args):
    run = subprocess.run(["git"] + list(args), cwd=where, capture_output=True, text=True, env=repository.git_env())
    if run.returncode:
        raise AssertionError("git %s: %s" % (" ".join(args), run.stderr))
    return run.stdout


def new_repository(name):
    """A new git repository under build/, with no commit. Each call starts it again from no file."""
    where = os.path.join(WORK, name)
    # Git writes its object files read-only, and Windows does not remove a read-only file. Thus each file is made
    # writable first.
    for folder, _, files in os.walk(where):
        for one in files:
            os.chmod(os.path.join(folder, one), stat.S_IWRITE | stat.S_IREAD)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    git(where, "init", "-q")
    git(where, "config", "user.email", "test@example.invalid")
    git(where, "config", "user.name", "test")
    git(where, "config", "commit.gpgsign", "false")
    return where


class Patched(object):
    """Sets attributes of a module for the life of a with block, and then puts the old values back."""

    def __init__(self, module, **values):
        self.module = module
        self.values = values
        self.kept = {}

    def __enter__(self):
        for name, value in self.values.items():
            self.kept[name] = getattr(self.module, name)
            setattr(self.module, name, value)
        return self

    def __exit__(self, *ignored):
        for name, value in self.kept.items():
            setattr(self.module, name, value)


class TheDiffAndThePrintedText(unittest.TestCase):
    def test_a_hole_in_an_added_line(self):
        diff = os.path.join(WORK, "holes.diff")
        write(
            diff,
            "--- a/page.md\n+++ b/page.md\n@@ -1 +1,3 @@\n context\n+the is fine\n+a clean line\n"
            "--- /dev/null\n+++ /dev/null\n+and and\n",
        )
        self.assertEqual(
            [("page.md", holes.NO_NOUN, "the is fine"), ("/dev/null", "doubled conjunction", "and and")],
            holes.diff_holes(diff),
        )

    def test_a_smart_quote_and_a_passage_about_the_mark(self):
        found = punctuation.smart_quotes(["it’s a “word”"])
        self.assertEqual(3, len(found))
        held = ledger.Ledger()
        about = ["the apostrophe of it’s glosses"]
        self.assertEqual([], punctuation.smart_quotes(about, path="dir\\page.md", ledger=held))
        self.assertEqual(1, held.total())
        self.assertEqual([], punctuation.smart_quotes(about))
        self.assertEqual([], punctuation.smart_quotes(["`it’s` is a name"]))

    def test_the_printed_strings_of_a_script(self):
        lines = [
            "say('a tapestry of parts')",
            "self.print('plain text')",
            "handlers[0]('a tapestry')",
            "log('a tapestry')",
            "print(write('nested'))",
            "print(7)",
        ]
        self.assertEqual(
            [(1, "a tapestry of parts"), (2, "plain text"), (5, "nested")],
            printed.printed_strings("tool.py", lines),
        )
        hits = printed.printed_hits("tool.py", lines)
        self.assertEqual(1, len(hits))
        self.assertEqual(1, hits[0][0])
        self.assertEqual([], printed.printed_hits("page.md", lines))
        self.assertEqual([], printed.printed_strings("tool.py", ["print("]))


class TheRatchet(unittest.TestCase):
    def test_a_file_of_ceilings_reads_back(self):
        path = os.path.join(WORK, "ratchet.tsv")
        self.assertIsNone(ratchet.ratchet_read(os.path.join(WORK, "absent.tsv")))
        ratchet.ratchet_write(path, {"b.md": 2, "a.md": 0, "c.md": 5})
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n")
        self.assertEqual({"b.md": 2, "c.md": 5}, ratchet.ratchet_read(path))

    def test_the_slack_of_each_ceiling(self):
        rows = ratchet.ratchet_slack({"README.md": 5, "absent.md": 9, "LICENSE": 1}, {"README.md": 2, "LICENSE": 1})
        self.assertEqual([(3, 5, 2, "README.md")], rows)

    def test_the_staged_files_under_a_root(self):
        where = new_repository("staged")
        for name in ("docs/a.md", "docs/build/b.md", "other/c.md", "one.md"):
            write(os.path.join(where, name), "text\n")
        git(where, "add", "-A")
        with Patched(ratchet, REPOSITORY=where):
            self.assertEqual({"docs/a.md", "docs/build/b.md", "other/c.md", "one.md"}, ratchet.staged_paths())
            found = ratchet.staged_under([os.path.join(where, "docs"), os.path.join(where, "one.md")])
        self.assertEqual(
            sorted([os.path.join(where, "docs", "a.md"), os.path.join(where, "one.md")]),
            sorted(os.path.normpath(one) for one in found),
        )


class TheRepository(unittest.TestCase):
    def test_a_missing_root_stops_the_run(self):
        repository.refuse_missing([ROOT])
        absent = os.path.join(WORK, "absent")
        with self.assertRaises(SystemExit):
            repository.refuse_missing([ROOT, absent])

    def test_git_with_no_directory_gives_no_answer(self):
        self.assertIsNone(repository.git_say(os.path.join(WORK, "absent"), ("status",)))
        self.assertIsNone(repository.git_say(WORK, ("no-such-command",)))

    def test_the_main_checkout(self):
        where = new_repository("checkout")
        with Patched(repository, REPOSITORY=where):
            self.assertEqual(os.path.normcase(where), os.path.normcase(repository.main_checkout()))
        # GIT_CEILING_DIRECTORIES stops the search of git at the directory above the tree. Thus git finds no checkout.
        plain = os.path.join(WORK, "plain", "tree")
        os.makedirs(plain, exist_ok=True)
        os.environ["GIT_CEILING_DIRECTORIES"] = os.path.dirname(plain)
        try:
            with Patched(repository, REPOSITORY=plain):
                self.assertEqual(plain, repository.main_checkout())
        finally:
            del os.environ["GIT_CEILING_DIRECTORIES"]
        inner = os.path.join(where, "inner")
        os.makedirs(inner, exist_ok=True)
        with Patched(repository, REPOSITORY=inner):
            self.assertEqual(os.path.normcase(where), os.path.normcase(repository.main_checkout()))


class TheSteView(unittest.TestCase):
    def test_the_view_of_a_comment(self):
        said = [
            '// @param work The span. See "the text." of RFC 1.',
            '// The rule reads "a quotation that',
            '// goes on" here, and `"a mark in a span"` is code.',
            "int value; ///< The count of the parts.",
            "// @code",
            "// x = 1;",
            "// @endcode",
            "",
            "// @p name and @ref other_name are names.",
        ]
        view = ste.comment_text(said)
        code = ste.checker().CODE_SPAN
        self.assertEqual('- @param `work` The span. See "%s." of RFC 1.' % code, view[0])
        self.assertEqual('The rule reads "%s' % code, view[1])
        self.assertEqual('%s" here, and `"a mark in a span"` is code.' % code, view[2])
        self.assertEqual("- The count of the parts.", view[3])
        self.assertEqual(["", "", ""], view[4:7])
        self.assertEqual("", view[7])
        self.assertEqual("@p `name` and @ref `other_name` are names.", view[8])

    def test_an_empty_quotation_stays_empty(self):
        self.assertEqual(('a "" b', False), ste.quoted('a "" b', False))
        self.assertEqual(-1, ste.open_mark('`"` only', 0))
        code = ste.checker().CODE_SPAN
        self.assertEqual(('"%s"' % code, False), ste.quoted('"a"', False))
        self.assertEqual("@p 1x and @p `name`", ste.named("@p 1x and @p name"))

    def test_the_findings_of_a_comment(self):
        said = ["// The value is set by the caller."]
        found = ste.ste_findings(said)
        self.assertTrue(any("passive" in what for _, what in found))
        with Patched(ste, STE_NAMES=os.path.join(WORK, "absent.txt")):
            self.assertEqual(found, ste.ste_findings(said))


class TheChangedLines(unittest.TestCase):
    def test_the_lines_of_a_change(self):
        where = new_repository("changed")
        write(os.path.join(where, "a.md"), "one\ntwo\nthree\n")
        write(os.path.join(where, "gone.md"), "text\n")
        git(where, "add", "-A")
        git(where, "commit", "-q", "-m", "first")
        write(os.path.join(where, "a.md"), "one\nTWO\nthree\nfour\n")
        os.remove(os.path.join(where, "gone.md"))
        write(os.path.join(where, "new.md"), "x\ny\n")
        write(os.path.join(where, "café.md"), "z\n")
        with Patched(changed, REPOSITORY=where):
            scope = changed.changed_scope([], lambda name: None)
            self.assertEqual({2, 4}, scope["a.md"])
            self.assertEqual({1, 2}, scope["new.md"])
            self.assertNotIn("gone.md", scope)
            self.assertEqual(2, len([name for name in scope if name.endswith(".md")]))
            self.assertEqual([os.path.join(where, "a.md")], changed.changed_paths({"a.md": {2}}))
            self.assertTrue(changed.on_changed("dir\\a.md", {"dir/a.md": {2}}, 2))
            self.assertEqual({}, changed.changed_scope(["--staged"], lambda name: None))
            git(where, "add", "a.md")
            self.assertEqual({"a.md": {2, 4}}, changed.changed_scope(["--staged"], lambda name: None))
            self.assertEqual(
                {"a.md": {2, 4}}, changed.changed_scope([], lambda name: "HEAD" if name == "--base" else None)
            )
        os.environ["GIT_CEILING_DIRECTORIES"] = os.path.join(WORK, "plain")
        try:
            with Patched(changed, REPOSITORY=os.path.join(WORK, "plain", "tree")):
                self.assertIsNone(changed.changed_scope([], lambda name: None))
        finally:
            del os.environ["GIT_CEILING_DIRECTORIES"]


def walk_tree():
    """A tree of each kind of file that the walk reads or declines. The caches of the walks start empty."""
    tree = os.path.join(WORK, "walk")
    shutil.rmtree(tree, ignore_errors=True)
    write(os.path.join(tree, "page.md"), "text\n")
    write(os.path.join(tree, "built.html"), "<script>var DATA = {}</script>\n")
    write(os.path.join(tree, "workbooks", "paper", "README.md"), "text\n")
    write(os.path.join(tree, "workbooks", "paper", "chapters", "one.tex"), "text\n")
    write(os.path.join(tree, "quoted", verbatim.VERBATIM_MARKER), "")
    write(os.path.join(tree, "quoted", "rfc.md"), "text\n")
    write(os.path.join(tree, "build", "skipped.md"), "text\n")
    verbatim._VERBATIM_CACHE.clear()
    docs_check._MANIFEST_DIRS.clear()
    docs_check._MANIFEST_INDEX.clear()
    return tree


class TheWalk(unittest.TestCase):
    def test_the_walk_takes_what_a_person_wrote(self):
        tree = walk_tree()
        held = ledger.Ledger()
        roots = [tree, os.path.join(HERE, "test_docs_check_units.py"), os.path.join(HERE, "docs_check", "run.py")]
        found = docs_check.walk_markdown(roots, ledger=held)
        self.assertEqual(
            sorted([os.path.join(tree, "page.md"), os.path.join(tree, "workbooks", "paper", "README.md")]),
            sorted(found),
        )
        rules = [line.split(":")[0].strip() for line in held.report() if not line.startswith("      ")]
        self.assertEqual(
            sorted(["gate self-test", "verbatim third-party", "generated chapter", "generated page"]), sorted(rules)
        )
        self.assertEqual(found, docs_check.walk_markdown(roots))
        os.makedirs(os.path.join(tree, "folder.html"), exist_ok=True)
        self.assertFalse(files.generated_page(os.path.join(tree, "folder.html")))


class TheSeparateProject(unittest.TestCase):
    """A stand-in for vendored.py marks one file of the test tree as a file of a separate project."""

    def setUp(self):
        self.tree = os.path.join(WORK, "separate")
        shutil.rmtree(self.tree, ignore_errors=True)
        write(os.path.join(self.tree, "ours.md"), "text\n")
        write(os.path.join(self.tree, "theirs.md"), "text\n")
        self.kept = files.VENDORED
        files.VENDORED = types.SimpleNamespace(is_vendored=lambda rel: rel.endswith("theirs.md"))

    def tearDown(self):
        files.VENDORED = self.kept

    def test_the_walk_skips_a_file_of_a_separate_project_with_or_without_a_ledger(self):
        held = ledger.Ledger()
        ours = [os.path.join(self.tree, "ours.md")]
        self.assertEqual(files.walk_markdown([self.tree], ledger=held), ours)
        self.assertEqual(files.walk_markdown([self.tree]), ours)
        self.assertIn("separate project", "\n".join(held.report()))

    def test_a_path_with_no_relative_form_is_not_a_separate_project(self):
        def no_relative_form(path, start):
            raise ValueError("path is on mount 'D:', start on mount 'E:'")

        kept = files.os.path.relpath
        files.os.path.relpath = no_relative_form
        try:
            self.assertFalse(files._separate_project(os.path.join(self.tree, "theirs.md")))
        finally:
            files.os.path.relpath = kept

    def test_no_vendored_list_means_no_separate_project(self):
        files.VENDORED = None
        self.assertFalse(files._separate_project(os.path.join(self.tree, "theirs.md")))

    def test_a_repository_with_no_vendored_list_loads_none(self):
        kept = files.REPOSITORY
        files.REPOSITORY = self.tree
        try:
            self.assertIsNone(files._load_vendored())
        finally:
            files.REPOSITORY = kept


class TheManifestAndTheFixes(unittest.TestCase):
    def setUp(self):
        self.home = os.path.join(WORK, "attested")
        shutil.rmtree(self.home, ignore_errors=True)
        write(
            os.path.join(self.home, "MANIFEST.tsv"),
            "# Reconcile with python tools/sign.py --write.\n"
            "sha256\tpath\n"
            "abc\tpage.md\n"
            "a row with no tab\n"
            "abc\t\n",
        )
        write(os.path.join(self.home, "MANIFEST.tsv.asc"), "signature\n")
        write(os.path.join(self.home, "page.md"), "text\n")
        write(os.path.join(self.home, "other.md"), "text\n")
        walk_tree()

    def test_a_listed_file(self):
        page = os.path.join(self.home, "page.md")
        listed = docs_check.manifest_listed(page)
        self.assertEqual(
            (os.path.join(self.home, "MANIFEST.tsv"), os.path.join(self.home, "MANIFEST.tsv.asc")), listed[:2]
        )
        self.assertEqual(listed, docs_check.manifest_listed(page))
        self.assertIsNone(docs_check.manifest_listed(os.path.join(self.home, "other.md")))
        self.assertIsNone(docs_check.manifest_listed(os.path.join(WORK, "walk", "page.md")))
        deep = os.path.join(WORK, *(["level"] * 30))
        self.assertIsNone(docs_check.manifest_home(deep))
        self.assertEqual("Reconcile with python tools/sign.py --write.", docs_check.reconcile_command(listed[0]))
        self.assertIn("re-sign it", docs_check.reconcile_command(os.path.join(WORK, "absent.tsv")))
        bare = os.path.join(WORK, "bare.tsv")
        write(bare, "# no command here\nsha256\tpath\n")
        self.assertIn("re-sign it", docs_check.reconcile_command(bare))

    def test_why_a_rewrite_may_not_touch_a_site(self):
        page = os.path.join(self.home, "page.md")
        self.assertIn("tier A", docs_check.fix_error(page, "A"))
        self.assertIn("attested as page.md in MANIFEST.tsv, signed by", docs_check.fix_error(page, "alphabet"))
        quoted = os.path.join(WORK, "walk", "quoted", "rfc.md")
        self.assertIn("declared by a", docs_check.fix_error(quoted, "alphabet"))
        free = os.path.join(WORK, "walk", "page.md")
        self.assertIn("generated by gen.py", docs_check.fix_error(free, "alphabet", 3, {3: "gen.py"}))
        self.assertIn("RFC 2119", docs_check.fix_error(free, "alphabet", line="It MUST hold."))
        self.assertIn("names a standard", docs_check.fix_error(free, "alphabet", line="See RFC 9000."))
        self.assertIsNone(docs_check.fix_error(free, "alphabet", line="plain"))
        errors, allowed = [], []
        lines = ["the neighbour of a tapestry"]
        docs_check.fix_plan(free, lines, lines, {}, errors, allowed)
        self.assertEqual(1, len(allowed))
        self.assertIn("token for token", allowed[0])
        self.assertTrue(errors)
        errors, allowed = [], []
        docs_check.fix_plan("tool.py", ["# the neighbour"], ["the neighbour", "x"], {}, errors, allowed)
        self.assertEqual(1, len(allowed))

    def test_the_manifests_and_the_refs_of_the_roots(self):
        found = docs_check.manifests_covering(
            [self.home, os.path.join(self.home, "page.md"), os.path.join(WORK, "walk")]
        )
        self.assertEqual([os.path.join(self.home, "MANIFEST.tsv")], found)
        where = new_repository("refs")
        self.assertIsNone(docs_check.tree_ref(where))
        self.assertIsNone(docs_check.tree_ref(where))
        other = new_repository("refs_pushed")
        write(os.path.join(other, "a.md"), "text\n")
        git(other, "add", "-A")
        git(other, "commit", "-q", "-m", "first")
        git(other, "update-ref", "refs/remotes/origin/main", "HEAD")
        answer = docs_check.tree_ref(os.path.join(other, "a.md"))
        self.assertEqual("reachable from origin/main", answer[2])
        self.assertFalse(answer[3])
        self.assertEqual([answer], docs_check.refs_for([other, os.path.join(other, "a.md")]))


class TheEdges(unittest.TestCase):
    def test_the_edges_of_each_reader(self):
        self.assertEqual([], docs_check.walk_markdown([os.path.join(ROOT, "library.json")]))
        table = os.path.join(WORK, "plain.tsv")
        write(table, "phrase\tplain\tsection\nin the vicinity of\tnear\t2.5.1\nno tab here\n\tempty\t1\n")
        with Patched(grammar, PLAIN_TABLE=table):
            self.assertEqual([("in the vicinity of", "near", "2.5.1")], grammar.plain_rows())
        docs_check._MANIFEST_DIRS.clear()
        self.assertIsNone(docs_check.manifest_home(os.path.abspath(os.sep)))
        comments = os.path.join(WORK, "comments.tsv")
        write(comments, "# a header with no command\n# and a second line\n")
        self.assertIn("re-sign it", docs_check.reconcile_command(comments))
        self.assertEqual([], printed.printed_hits("tool.py", ["print('undelved')"]))

    def test_the_main_checkout_of_a_linked_worktree(self):
        where = new_repository("linked")
        write(os.path.join(where, "a.md"), "text\n")
        git(where, "add", "-A")
        git(where, "commit", "-q", "-m", "first")
        linked = os.path.join(WORK, "linked_worktree")
        git(where, "worktree", "prune")
        shutil.rmtree(linked, ignore_errors=True)
        git(where, "worktree", "add", "-q", linked)
        with Patched(repository, REPOSITORY=linked):
            self.assertEqual(os.path.normcase(where), os.path.normcase(repository.main_checkout()))


class TheMarkdown(unittest.TestCase):
    def test_tables_leftovers_and_links(self):
        self.assertEqual(
            [(2, "table header with no rows under it"), (6, "table header with no rows under it")],
            docs_check.empty_tables(["| a |", "|---|", "", "| b |", "|---|", "| 1 |", "|---|"])[:1]
            + docs_check.empty_tables(["| a |", "|---|", "| 1 |", "", "| b |", "|---|"]),
        )
        found = docs_check.markdown_leftovers(["---", "**bold**", "\\_it\\_ here", "======", "plain"])
        self.assertEqual([1, 2, 3], [at for at, _ in found])
        page = os.path.join(WORK, "walk", "page.md")
        walk_tree()
        lines = [
            "[a](absent.md) [b](page.md) [c](https://x.invalid) [d](/abs) [e](@ref NAME) [f](a * b)",
            "[g](const char *p) [h](uint8_t slot, size_t len) [i](docs/a.md, docs/b.md)",
            "```",
            "[j](also_absent.md)",
            "```",
            "`[k](in_a_span.md)`",
        ]
        found = docs_check.dead_links(page, lines)
        self.assertEqual(
            [
                (1, "link to a file that is not there: absent.md"),
                (2, "link to a file that is not there: docs/a.md, docs/b.md"),
            ],
            found,
        )
        self.assertFalse(docs_check.path_candidate(""))


class TheOracle(unittest.TestCase):
    def test_the_tables_and_the_picks(self):
        from docs_check import oracle

        held = oracle.counted()
        self.assertGreater(held["the"], 0)
        self.assertEqual(0, held["orior"])
        self.assertEqual([(held["the"], "the"), (0, "zzzunused")], oracle.pick("rank", ["The", "zzzunused"]))
        self.assertIsNone(oracle.pick("after", []))
        self.assertTrue(oracle.pick("after", ["of"]))
        self.assertTrue(oracle.pick("before", ["the"]))
        self.assertIsNotNone(oracle.pick("between", ["of", "the"]))
        self.assertIsNone(oracle.pick("between", ["of"]))
        self.assertIsNone(oracle.pick("sideways", ["of"]))
        self.assertEqual([("in the vicinity of", "near", "2.5.1")], oracle.plain_for(["in the  vicinity of it"]))
        self.assertEqual([(1, "c")], oracle.between({"a": [(5, "c"), (2, "d")]}, {"b": [(1, "c")]}, "a", "b"))

        absent = os.path.join(WORK, "absent.tsv")
        words = os.path.join(WORK, "project_words.tsv")
        write(words, "word\twhat\n\t\nkeyword\tname\n")
        web = os.path.join(WORK, "web.tsv")
        write(web, "first\tsecond\tcount\nof\tthe\t3\nshort\trow\n")
        with Patched(oracle, WORD_TABLE=absent, PROJECT_TABLE=words, WEB_TABLE=web):
            self.assertEqual({"keyword": 0}, oracle.counted())
            self.assertEqual(([(3, "the")], [(3, "of")]), (oracle.adjacent()[0]["of"], oracle.adjacent()[1]["the"]))
        with Patched(oracle, WORD_TABLE=absent, PROJECT_TABLE=absent, WEB_TABLE=absent):
            self.assertEqual({}, oracle.counted())
            self.assertEqual(({}, {}), oracle.adjacent())

    def test_the_words_off_the_list(self):
        from docs_check import oracle

        tree = walk_tree()
        write(os.path.join(tree, "page.md"), "The zzqword and the zzqword, of an ox.\n")
        rows, uses = oracle.offlist([tree])
        self.assertEqual((2, 1, "zzqword"), rows[0])
        self.assertEqual(2, uses)
        self.assertEqual(list(docs_check.DEFAULT_ROOTS), oracle.oracle_roots([]))
        # A name that is not under the current directory resolves beside the repository, where it exists there.
        here = os.getcwd()
        os.chdir(WORK)
        try:
            self.assertEqual(
                [tree, os.path.join(repository.REPOSITORY, "README.md"), "absent_root"],
                oracle.oracle_roots([tree, "README.md", "absent_root"]),
            )
        finally:
            os.chdir(here)


class TheProseView(unittest.TestCase):
    def test_a_marker_that_cuts_a_sentence(self):
        lines = [
            "# the rule reads",
            "# docs-check: end quoting",
            "# and goes on",
            "#",
            "# A whole sentence.",
            "# docs-check: end quoting",
            "# and more",
            "# docs-check: end quoting",
            "#",
            "# Capital start.",
            "# docs-check: end quoting",
        ]
        self.assertEqual([2], [at for at, _ in docs_check.marker_edges(lines)])
        self.assertIsNone(docs_check.near_marker(["#", ""], 0, 1))

    def test_the_view_of_a_tex_file(self):
        lines = [
            "A \\textbf{bold} word. % note",
            "Math $x$ and $$y$$ and \\[z\\] and \\(w\\).",
            "A ``quoted'' part, a \\texttt{path}, and \\begin{itemize} \\item one & two \\\\",
        ]
        view = docs_check.prose_only("paper.tex", lines)
        self.assertEqual("A   bold  word. ", view[0])
        self.assertNotIn("$", view[1])
        self.assertNotIn("path", view[2])
        self.assertNotIn("&", view[2])


class TheReadings(unittest.TestCase):
    def said(self, call, *args):
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        with contextlib.redirect_stdout(out):
            status = call(*args)
        out.flush()
        return status, out.buffer.getvalue().decode("utf-8")

    def test_each_reading(self):
        from docs_check import readings

        def given(values):
            return lambda name: values.get(name)

        status, text = self.said(readings.reading, ["--pick=rank", "the"], given({"--pick": "rank"}))
        self.assertEqual(0, status)
        status, text = self.said(readings.reading, ["--pick"], given({}))
        self.assertEqual(4, status)
        self.assertIn("--pick takes", text)
        status, text = self.said(readings.reading, ["--pick=after", "zzqnone"], given({"--pick": "after"}))
        self.assertIn("no such juxtaposition", text)
        status, text = self.said(readings.reading, ["--pick=plain"], given({"--pick": "plain"}))
        self.assertEqual(4, status)
        status, text = self.said(readings.reading, ["--pick=plain", "plain", "words"], given({"--pick": "plain"}))
        self.assertIn("names no phrase", text)
        status, text = self.said(readings.show_plain_for, ["in", "the", "vicinity", "of"])
        self.assertIn("near", text)
        write(os.path.join(WORK, "leave.tsv"), "phrase\tplain\tsection\nin order to\t\t2.5.1\n")
        with Patched(grammar, PLAIN_TABLE=os.path.join(WORK, "leave.tsv")):
            status, text = self.said(readings.show_plain_for, ["in", "order", "to"])
        self.assertIn("(leave it out)", text)

        tree = walk_tree()
        words = " ".join("zzq%s%s" % (chr(97 + one // 26), chr(97 + one % 26)) for one in range(70))
        write(os.path.join(tree, "page.md"), words + "\n")
        status, text = self.said(readings.reading, ["--offlist", tree], given({}))
        self.assertIn("... and", text)
        write(os.path.join(tree, "page.md"), "zzqone\n")
        status, text = self.said(readings.reading, ["--offlist", tree], given({}))
        self.assertNotIn("... and", text)

        status, text = self.said(readings.reading, ["--holes"], given({}))
        self.assertEqual(4, status)
        status, text = self.said(readings.reading, ["--holes=x"], given({"--holes": os.path.join(WORK, "absent.diff")}))
        self.assertEqual(4, status)
        diff = os.path.join(WORK, "holes.diff")
        write(diff, "+++ b/page.md\n+the is fine\n")
        status, text = self.said(readings.reading, ["--holes=x"], given({"--holes": diff}))
        self.assertIn("1 suspect line(s)", text)
        self.assertIsNone(readings.reading(["page.md"], given({})))

        rows = [(30 - one, 40, 10 + one, "f%d.md" % one) for one in range(21)]
        status, text = self.said(readings.show_slack, rows, "ratchet.tsv")
        self.assertIn("... and 1 more", text)
        status, text = self.said(readings.show_slack, [], "ratchet.tsv")
        self.assertNotIn("slack  ceiling", text)
        import re as pattern

        status, text = self.said(
            readings.show_lines,
            "dir\\page.md",
            ["one", "two"],
            [(1, "tier B x"), (2, "other")],
            pattern.compile("tier"),
            3,
        )
        self.assertIn("== dir/page.md:1", text)
        self.assertIn("2| two", text)
        self.assertNotIn("3|", text)
        self.assertEqual(0, readings.as_argv(lambda: None, "--flag"))


def run_main(args, *patches):
    """(status, output) of one run of docs_check with these arguments, under each Patched given."""
    from docs_check import run

    kept = sys.argv
    sys.argv = ["docs_check"] + list(args)
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    try:
        with contextlib.ExitStack() as stack:
            for one in patches:
                stack.enter_context(one)
            with contextlib.redirect_stdout(out):
                status = run.main()
    finally:
        sys.argv = kept
    out.flush()
    return status, out.buffer.getvalue().decode("utf-8")


def finding_tree():
    """A tree with one file of each kind, and each kind of finding in it."""
    tree = walk_tree()
    shutil.rmtree(os.path.join(tree, "quoted"))
    shutil.rmtree(os.path.join(tree, "workbooks"))
    os.remove(os.path.join(tree, "built.html"))
    page = [
        "An em dash — here.",
        "| a |",
        "|---|",
        "",
        "[a](absent.md)",
    ]
    page += ["The neighbour %d." % one for one in range(21)]
    page += ["A tapestry %d." % one for one in range(21)]
    page += ["<!-- BEGIN GENERATED (gen.py) -->", "A tapestry in the region."]
    write(os.path.join(tree, "page.md"), "\n".join(page) + "\n")
    write(os.path.join(tree, "paper.tex"), "Some **bold** text.\n")
    write(
        os.path.join(tree, "tool.py"),
        "# SPDX-License-Identifier: AGPL-3.0-or-later\n\n# The value is set by the caller.\nprint('a tapestry')\n",
    )
    write(os.path.join(tree, "MANIFEST.tsv"), "# Reconcile with python tools/sign.py --write.\nsha256\tpath\n")
    return tree


class TheRun(unittest.TestCase):
    def test_a_run_with_each_finding(self):
        from docs_check import run

        tree = finding_tree()
        status, text = run_main([tree, "--show=tapestry", "--show-after=1", "--fix", "--strict"])
        self.assertEqual(1, status)
        for said in ("BREAK", "prose", "== ", "would rewrite: 21", "      ... and 1 more", "ERROR:", "signed manifest"):
            self.assertIn(said, text)
        os.remove(os.path.join(tree, "page.md"))
        os.remove(os.path.join(tree, "paper.tex"))
        status, text = run_main([tree, "--fix"])
        self.assertEqual(0, status)
        self.assertIn("legal block", text)
        self.assertNotIn("... and", text)
        status, text = run_main([tree, "--strict"])
        self.assertEqual(1, status)
        self.assertEqual("page.md", run.repository_name(os.path.join(repository.REPOSITORY, "page.md")))
        self.assertEqual("build/test_docs_check_units/walk/a.md", run.repository_name(os.path.join(tree, "a.md")))
        with Patched(run, REPOSITORY=os.path.join(WORK, "elsewhere")):
            self.assertEqual(os.path.join(tree, "a.md"), run.repository_name(os.path.join(tree, "a.md")))

    def test_the_refusals_of_the_command_line(self):
        self.assertEqual(4, run_main(["--ratchet=x.tsv", "root"])[0])
        self.assertEqual(4, run_main(["--changed", "root"])[0])
        self.assertEqual(0, run_main(["--pick=rank", "the"])[0])
        status, text = run_main(["absent_root_name"])
        self.assertEqual(2, status)
        self.assertIn("NOT FOUND", text)
        self.assertIn("does not exist", text)

    def test_a_root_beside_the_repository(self):
        here = os.getcwd()
        os.chdir(WORK)
        try:
            status, text = run_main(["library.json"])
        finally:
            os.chdir(here)
        self.assertIn("library.json", text)

    def test_the_changed_lines(self):
        from docs_check import run

        where = new_repository("changed_run")
        write(os.path.join(where, "page.md"), "A tapestry.\n")
        write(os.path.join(where, "old.md"), "— An old dash.\nText.\n")
        git(where, "add", "-A")
        git(where, "commit", "-q", "-m", "first")
        moved = (Patched(changed, REPOSITORY=where), Patched(run, REPOSITORY=where))
        write(os.path.join(where, "old.md"), "— An old dash.\nNew text.\n")
        status, text = run_main(["--changed"], *moved)
        self.assertEqual(0, status)
        self.assertIn("0 breaking, 0 prose. The", text)
        git(where, "checkout", "--", "old.md")
        status, text = run_main(["--changed"], *moved)
        self.assertEqual(0, status)
        self.assertIn("no changed lines", text)
        write(os.path.join(where, "page.md"), "A tapestry.\n— A dash.\n[a](absent.md)\n")
        status, text = run_main(["--changed"], *moved)
        self.assertEqual(1, status)
        self.assertIn("on the 2 line(s) this change added across 1 file(s): 2 breaking, 0 prose", text)
        write(os.path.join(where, "page.md"), "A tapestry.\nA second tapestry.\n")
        self.assertEqual(0, run_main(["--changed"], *moved)[0])
        self.assertEqual(1, run_main(["--changed", "--strict"], *moved)[0])
        os.environ["GIT_CEILING_DIRECTORIES"] = os.path.join(WORK, "plain")
        try:
            status, text = run_main(["--changed"], Patched(changed, REPOSITORY=os.path.join(WORK, "plain", "tree")))
        finally:
            del os.environ["GIT_CEILING_DIRECTORIES"]
        self.assertEqual(2, status)

    def test_the_ratchet(self):
        from docs_check import run

        where = new_repository("ratchet_run")
        write(os.path.join(where, "a.md"), "A tapestry.\nA tapestry.\n")
        write(os.path.join(where, "b.md"), "Plain.\n")
        write(os.path.join(where, "c.md"), "A tapestry.\n")
        write(os.path.join(where, "d.json"), "{}\n")
        git(where, "add", "-A")
        ceilings = os.path.join(WORK, "ratchet_run.tsv")
        write(ceilings, "a.md\t2\nb.md\t5\n")
        moved = (
            Patched(run, REPOSITORY=where, DEFAULT_ROOTS=(where,)),
            Patched(ratchet, REPOSITORY=where),
        )
        status, text = run_main(["--ratchet=" + ceilings, "--staged"], *moved)
        self.assertEqual(3, status)
        self.assertIn("RISEN c.md: 1 prose finding(s), ceiling 0", text)
        self.assertIn("1 lowered", text)
        self.assertEqual({"a.md": 2}, ratchet.ratchet_read(ceilings))
        self.assertEqual(4, run_main(["--ratchet=" + os.path.join(WORK, "absent.tsv")], *moved)[0])
        written = os.path.join(WORK, "ratchet_written.tsv")
        status, text = run_main(["--ratchet-write=" + written, where], *moved)
        self.assertIn("ratchet written: 2 file(s)", text)
        status, text = run_main(["--ratchet=" + written], *moved)
        self.assertEqual(0, status)
        write(ceilings, "a.md\t9\nc.md\t9\n")
        status, text = run_main(["--slack", where], *moved, Patched(run, DEFAULT_RATCHET=ceilings))
        self.assertIn("slack in ratchet_run.tsv: 2 entr(ies)", text)
        self.assertEqual(
            4, run_main(["--slack", where], *moved, Patched(run, DEFAULT_RATCHET=os.path.join(WORK, "absent.tsv")))[0]
        )

    def test_a_staged_run_with_no_file_under_the_roots(self):
        where = new_repository("staged_none")
        status, text = run_main(["--staged", where], Patched(ratchet, REPOSITORY=where))
        self.assertEqual(0, status)
        self.assertIn("no staged file falls under the checked roots", text)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
