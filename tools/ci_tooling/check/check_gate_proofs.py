#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Each gate of CI has a test that puts a defect in front of it, and that expects a refusal.

A gate that finds nothing looks the same as a tree with no defect. PROOFS names one test for each gate. A gate is a guard
of `ci.py check`, or a module of tools/ci_tooling/check, trace or coverage that a workflow runs. A module with a name
that starts with `prove_` is a proof itself.

    python -m tools.ci_tooling.check.check_gate_proofs

The exit status is 0 when each gate has its test and each test is there, and 1 when not.
"""

import ast
import pathlib
import re
import sys

from tools.ci_tooling import ci

ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOLS = ROOT / "tools" / "ci_tooling"
WORKFLOWS = ROOT / ".github" / "workflows"
GATE = re.compile(r"tools[./]ci_tooling[./]((?:check|trace|coverage)[./]\w+)\b(?!\.tsv)")

GUARDS = "check/test_check_guards.py"
SOURCES = "check/test_source_checks.py"
TRACE = "trace/test_trace_source.py"
# The module of the gate, and the test that proves it: a file under tools/ci_tooling, and a function of it.
PROOFS = {
    "check.check_comments": (SOURCES, "test_a_comment_names_a_file_of_the_tree"),
    "check.check_coverage_xml": (
        "check/test_check_coverage_xml.py",
        "test_a_line_past_the_end_in_the_measured_tree_fails",
    ),
    "check.check_docs": (SOURCES, "test_each_kind_of_stale_citation"),
    "check.check_duplicate_symbols": (GUARDS, "test_a_tree_with_and_without_a_duplicate"),
    "check.check_examples": (SOURCES, "test_main_names_each_call"),
    "check.check_feature_needs": (
        "check/test_check_feature_needs.py",
        "test_a_feature_that_does_not_say_what_it_needs",
    ),
    "check.check_frame_specs": (GUARDS, "test_the_verdicts"),
    "check.check_gate_proofs": ("check/test_check_gate_proofs.py", "test_a_gate_with_no_proof"),
    "check.check_layering": ("check/test_check_layering.py", "test_each_failure_in_turn"),
    "check.check_libc": ("check/test_check_libc.py", "test_one_byte_of_libc_fails"),
    "check.check_matrix_outputs": (
        "check/test_check_matrix_outputs.py",
        "test_a_stale_cmake_file_fails_and_names_the_fix",
    ),
    "check.check_module_graph": (GUARDS, "test_a_cycle_and_a_clean_graph"),
    "check.check_null_ctx": (SOURCES, "test_the_floor"),
    "check.check_owned_context": (GUARDS, "test_each_kind_of_definition"),
    "check.check_secrets": ("check/test_check_secrets.py", "test_each_kind_is_found_and_not_printed"),
    "check.check_src_banned": (GUARDS, "test_each_ban_in_one_file"),
    "check.check_symbols": ("check/test_check_symbols.py", "test_the_baseline"),
    "check.check_test_coverage": (GUARDS, "test_the_units_that_no_env_names"),
    "check.check_test_matrix": (GUARDS, "test_a_dead_and_a_redundant_entry"),
    "check.check_tests_run": ("check/test_check_tests_run.py", "test_a_test_that_the_main_leaves_out"),
    "check.check_tests_skipped": ("check/test_check_tests_skipped.py", "test_a_case_that_no_build_runs"),
    "check.check_version_sites": (GUARDS, "test_each_kind_of_site"),
    "check.check_warnings": ("check/test_check_warnings.py", "test_each_planted_defect"),
    "check.check_web_assets": (
        "check/test_check_web_assets.py",
        "test_the_version_line_of_a_different_release_fails",
    ),
    "check.own_findings": ("check/test_own_findings.py", "test_a_finding_of_another_file_goes"),
    "check.stamp_version": (GUARDS, "test_the_modes"),
    "coverage.cov_gate": ("coverage/test_cov_gate.py", "test_a_line_loses_its_test"),
    "generate.gen_arduino_shims": (
        "generate/test_gen_arduino_shims.py",
        "test_check_fails_on_a_changed_shim_and_on_an_extra_one",
    ),
    "trace.machine": ("trace/test_machine.py", "test_a_difference_shows_both_lines"),
    "trace.matrix": (TRACE, "test_a_case_that_goes_away_opens_its_clause"),
    "trace.mutate": ("trace/test_mutate.py", "test_a_weak_case_does_not"),
    "trace.quotes": (TRACE, "test_other_words_fail_until_a_person_writes_them_down"),
    "trace.stack": ("trace/test_stack.py", "test_an_entry_over_the_limit"),
    "trace.turns": ("trace/test_turns.py", "test_the_proof_makes_one_ceiling_too_small"),
    "trace.wcet": ("trace/test_wcet.py", "test_each_difference_has_its_name"),
}


def gates(guards, workflows):
    """The modules of @p guards, and the modules that the text of a workflow runs."""
    found = set(guards)
    for text in workflows:
        found |= {name.replace("/", ".") for name in GATE.findall(text)}
    return {name for name in found if not name.rpartition(".")[2].startswith(("prove_", "test_"))}


def tests_of(path):
    """The names of the functions of a test file that assert something, or that call one of its functions that does."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    words = {node.name: ast.dump(node) for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    found = {name for name, text in words.items() if "assert" in text.lower()}
    called = re.compile("|".join(f"'{name}'" for name in sorted(found)) or "(?!)")
    return found | {name for name, text in words.items() if called.search(text.partition("body=")[2])}


def problems(needed, proofs, root):
    """What is wrong with the table @p proofs of the gates @p needed, for test files under @p root."""
    out = [f"{name} has no proof in PROOFS" for name in sorted(needed - set(proofs))]
    out += [f"{name} is no gate, and its row must go" for name in sorted(set(proofs) - needed)]
    for name, (path, test) in sorted(proofs.items()):
        if not (root / path).is_file():
            out.append(f"{name}: there is no file {path}")
        elif test not in tests_of(root / path):
            out.append(f"{name}: {path} has no test {test} that asserts something")
    return out


def main(argv):
    del argv
    needed = gates(ci.CHECK.values(), [path.read_text(encoding="utf-8") for path in sorted(WORKFLOWS.glob("*.yml"))])
    found = problems(needed, PROOFS, TOOLS)
    if found:
        print("check_gate_proofs: FAIL")
        print("\n".join("  " + one for one in found))
        return 1
    print(f"check_gate_proofs: OK - {len(needed)} gates, and each one has a test with a planted defect")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
