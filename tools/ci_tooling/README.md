# ci_tooling - the tooling of the repository

Each tool that **gates** or **generates** this repository is here. If CI can fail because of it, or if it
writes into a file in git, it belongs in this tree.

Read this before you add a tool. It gives the one mechanism for each shared problem. A second mechanism
for the same problem can disable the drift detection that the first gives, with no signal.

## Layout

| Directory   | Holds                                                   |
| ----------- | ------------------------------------------------------- |
| `generate/` | Writes into files in git. See the `--check` note below. |
| `check/`    | Fails CI on a violation. Writes nothing.                |
|             | `check_examples.py` reads sketches AND README code.     |
| `lib/`      | Shared primitives. Other code imports them, never runs. |
| `coverage/` | Coverage plans, runs, and the merge of reports.         |
| `sonar/`    | SonarCloud compile database and scan code.              |
| `assets/`   | Renders images and packs web assets.                    |
| `build/`    | Compiler wrappers (ccache).                             |

### What is NOT here

Domain tooling stays with its domain. A family of tools split across two roots is worse than one root:

- `test/harness.py` - test infrastructure (matrix, test runs, coverage, report)
- `tools/crypto/gen_crypto_vectors.py` and the other vector generators - test **data**
- `src/web_assets/wizard/*` - the web asset build
- `tools/git-hooks/` - git hooks
- `penetration_testing/`, `performance_benching/`, `reverse_engineering/` - separate domains

## The contract for a generator

Use [`lib/doc_region.py`](lib/doc_region.py). Do not write these four steps by hand.

```python
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import doc_region as dr  # noqa: E402  (path set above)

ROOT = dr.repo_root(__file__)
DOC = os.path.join(ROOT, "docs/MY_DOC.md")
REGION = dr.Region(DOC, "MY BLOCK", dr.tool_id(__file__))


def main():
    body = render()  # no markers, no prettier fences - dr.apply adds both
    return dr.apply(DOC, {REGION: body}, check="--check" in sys.argv)
```

Then add the region to the target document once, by hand:

```markdown
<!-- BEGIN GENERATED MY BLOCK (tools/ci_tooling/generate/gen_my_thing.py) -->
<!-- END GENERATED MY BLOCK -->
```

Then connect `--check` to a workflow. Thus an old region fails the build.

### `--check` is one flag in each tool, and it never writes

Each generator that writes a file in git supports `--check`, written exactly so. A workflow runs
each of them. A positional `check` in its place makes the documented flag exit 0. A gate that cannot fail
is worse than no gate, because the build passes and the document is still wrong.

`--check` is a **dry run**. It calculates what it would write, compares, reports, and touches nothing.
Never prune, remove, or write a side file on the check path.

The only exception is `gen_dep_graph.py`. To build `test/dep_graph.json` again needs a full compile pass.
Thus a check on each pull request costs more than the drift that it can find. Its `argparse` rejects
`--check` with an error, and does not act as if it checks. The two tools with command arguments
(`feature_budget`, `example_footprints`) take build logs. They write their usage, and do not accept a bare flag.

### Four rules

**1. Never calculate the repo root from a count of `dirname` levels.** Use `dr.repo_root(__file__)`,
which looks up the tree for a marker. A count breaks when a script moves, and it can point a generator
**above the repo root** with no signal.

**2. Each generated region is in a `prettier-ignore` fence, and `--check` compares bytes.** `Prettier`
runs _after_ the generators, and pads markdown tables again. Thus a simple byte compare reports STALE
permanently.

There are two ways out, and only one is correct. The correct way is to fence the region, and thus
`Prettier` does not change it. An exact compare then still finds real drift. The wrong way is to remove the
white space before the compare. That cannot see the drift that the check must find.

`dr.apply` adds each fence. Do not add a `norm()`.

**3. A generator that cannot make reliable output must fail, and not write.** The generator reads text from a
source file. If the file no longer contains that text, exit with a code that is not zero. A block that looks correct
but is wrong is worse than no block, because it looks reviewed.

**4. Make sure that a text substitution occurred.** `str.replace` with no match returns the input with no
change. Thus the generator "works", and sends the old text. Use `dr.sub_once(text, old, new, what)`.

## The contract for a checker

Exit with a code that is not zero, and write the file and the line of the violation on `stdout`/`stderr`.
Write nothing else.

The scope must match the documented rule. [`docs/SRCBANNED.md`](../../docs/SRCBANNED.md) names `src/`, and
`check_src_banned.py` reads `src/`. `check_examples.py` reads `examples/`: the sketches and the README code. **If a rule
names its scope in prose, the checker reads all of that scope, or the prose is wrong.**

Do not silence an alarm to make a checker pass. If the output is a false positive, prove it. Then add a
suppression in the source, with a reason. If it is real, fix it, or log it in
[`docs/BUGS.md`](../../docs/BUGS.md).

### A gate for a rule that the tree does not satisfy yet

`check_symbols.py` enforces [`docs/SYMBOLS.md`](../../docs/SYMBOLS.md), and the tree does not fully
comply with it. Thus a bare run reports a large set of violations. A checker in that position has two bad
options. It can stay out of CI, and then nothing stops the count from growth. Or it can fail the build
immediately, and then a person turns it off.

It takes a third option. `--baseline` records the known set, and `--check` fails only on violations that
are **not** in it. Thus the count can only go down. After a fix of a group of violations, run `--baseline`
again, and it records the new minimum. Do not add to a baseline to make a build pass. That makes an
alarm silent, with more steps.

Test a rule against the tree before you enforce it. `SYMBOLS.md` §4 is `PROTOCORE_<FILE>_H`, and not
`PROTOCORE_<PATH>_H`, because most header paths cannot fit in the 31-character limit.

## Run all of it locally

```sh
for g in tools/ci_tooling/generate/gen_*.py; do python3 "$g" --check || echo "STALE: $g"; done
python3 -m tools.ci_tooling.check.check_docs
python3 -m tools.ci_tooling.check.check_owned_context
python3 -m tools.ci_tooling.check.check_src_banned --all
python3 -m tools.ci_tooling.check.check_test_coverage
python3 -m tools.ci_tooling.check.check_examples
```

`check_test_coverage.py` checks that the `build_src_filter` of an environment in `test/test_matrix.json`
names each `src/` translation unit outside `test/core_setup/`. A compile alone does not count. Some
environments have no filter, and build the whole tree. Thus a compile alone marks each file as covered,
even when no test targets it.

It uses a minimum, as the other guards do. `--list` writes the current gaps, and `--save` records the
minimum again after a new test suite.

## One mechanism

Each generator that writes a region uses `lib/doc_region.py`. There is no `apply_to`, no marker search by
hand, and no second answer to the `Prettier` problem in this tree. Verify it with:

```sh
grep -rl "def apply_to\|prettier-ignore-start" tools/ci_tooling/generate/   # expect no matches
```
