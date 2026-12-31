# Tool inventory

Every script under `tools/`, indexed by what you need done and not by what it is called. Half
of these have names that do not tell what they do. Thus the same tool gets written two times.

**Run them through the harness.** `tools/harness.py` is the single entry point for this tree, as
`test/harness.py` is for `test/`: `harness.py list` is this inventory on the console, and
`harness.py list <group>` prints the hint that says what a first run of that tool gets wrong. Every
tool stays runnable by path; the harness lets a reader find it.

```
tools/harness.py help          every command's help in one call
tools/harness.py list          every tool, grouped by what it does
tools/harness.py list --all    every file under tools/, by directory
```

**The tables below come from code, and not from docstrings.** `harness.py doc gen` writes them
from each file's own flag surface, the write primitives it contains and the external commands it
invokes. A docstring is a claim; treat one that disagrees with these tables as the thing that is
wrong. `harness.py doc gen --check` fails when they are stale.

**They cannot go stale unnoticed.** The same generator is registered with CI as `tools_inventory`
(`tools/ci_tooling/generate/gen_tools_inventory.py`): Markdown Formatting runs it as
`ci gen --check` on every pull request, and Feature Tables regenerates and commits it on push to
main. A tool added without a table row reds the PR that added it.

`W` = contains a write primitive (`open(...,"w"/"a")`, `write_text`, `json.dump`, `shutil.copy`,
`os.replace`, or a shell redirect). Absent = read-only in the tree; deleting a build artifact does
not count.

`Flags` = flags the file itself reads (an `add_argument`, or a comparison against `argv`), never
flags it gives to another tool. `Shells out to` = commands named at a command position, kept in
a variable, or listed in a `for`. None of those find a command that is only an argument to a shell
function. Thus the column is a floor, and not a ceiling.

## I need to...

| I need to                                       | Run                                                                |
| ----------------------------------------------- | ------------------------------------------------------------------ |
| **read a module at all - do this first**        | `tools/harness.py view read blind <module.h>`                      |
| read it again with the names attached           | `tools/harness.py view read code <module.h>`                       |
| check the prose against the code, last          | `tools/harness.py view read claims <module.h>`                     |
| find the tool for a job at all                  | `tools/harness.py list`                                            |
| read a tool's hint before running it            | `tools/harness.py list <group>`                                    |
| know which envs my change affects               | `test/harness.py env select` (stdin or `--base/--head`)            |
| add a test env                                  | `test/harness.py env add`, then `env gen`                          |
| change a test env                               | `test/harness.py env update`, then `env gen`                       |
| rebuild `platformio.ini`                        | `test/harness.py env gen` (never hand-edit the ini)                |
| refresh the dependency graph after a rename     | `test/harness.py env deps`                                         |
| run the whole native suite and write the report | `test/harness.py run --report-out test/TEST_REPORT.md`             |
| regenerate coverage for Sonar                   | `test/harness.py run --coverage`                                   |
| see which modules are not the golden yet        | `tools/harness.py convert audit families`                          |
| know which checks ONE module fails, and why     | `tools/harness.py convert audit check <module.h>`                  |
| prove a shape check against the golden itself   | `tools/harness.py convert audit selfcheck`                         |
| rewrite the stale flat call sites of a module   | `tools/harness.py convert nsmap <map.json> --dry`                  |
| run every guard CI runs                         | `tools/harness.py ci check`                                        |
| check a `src/` file against the ban list        | `tools/harness.py ci check src_banned`                             |
| check naming against SYMBOLS.md                 | `tools/harness.py ci check symbols`                                |
| check the single-owner state rule               | `tools/harness.py ci check owned_context`                          |
| find a second definition of one symbol          | `tools/harness.py ci check duplicate_symbols`                      |
| find prose that cites something now gone        | `tools/harness.py ci check docs`                                   |
| find src files no env compiles                  | `tools/harness.py ci check test_coverage`                          |
| raise a ratcheted guard's floor                 | `tools/harness.py ci baseline <guard>`                             |
| regenerate every doc region                     | `tools/harness.py ci gen` (`--check` is what CI gates on)          |
| format the whole tree                           | `tools/harness.py ci fmt` (`--check` to report only)               |
| see the branches with no coverage, per file     | `tools/harness.py ci cov map --cov <report>`                       |
| plan coverage work that will not collide        | `tools/harness.py ci cov plan`                                     |
| run coverage over a few envs                    | `test/harness.py run --coverage --coverage-out <report> <env> ...` |
| rebuild the coverage report of the whole matrix | `test/harness.py run --coverage`                                   |
| compile every Arduino example for real          | `tools/harness.py ci check examples`                               |
| read a whole file at image density              | `tools/harness.py view png`                                        |
| move line ranges from one file into another     | `tools/harness.py edit move --dry-run`                             |
| strip comments before a pattern-driven rewrite  | `tools/harness.py edit comments` (dry until `--go`)                |
| check an OPC UA model against its NodeSets      | `tools/harness.py view conform`                                    |
| build several envs in the WSL clone             | `tools/harness.py build envs`                                      |
| measure what an `#include` costs                | `tools/harness.py measure includes`                                |
| measure what a feature costs in flash           | `tools/harness.py ci gen footprints`                               |
| tune a PID loop from a run log                  | `tools/harness.py measure pid`                                     |
| regenerate crypto KAT headers                   | `tools/harness.py crypto kat`                                      |
| mint SSH test keys                              | `tools/harness.py crypto sshkeys --if-absent`                      |
| commit a long message without a temp file       | `tools/harness.py hooks commit "subject" "para" ...` (`--dry`)     |
| point git at the tracked hooks                  | `tools/harness.py hooks install`                                   |
| check a converter still works after touching it | `tools/harness.py selftest`                                        |
| refresh the tables below                        | `tools/harness.py doc gen` (CI: `ci gen --check tools_inventory`)  |

<!-- BEGIN GENERATED TOOLS INVENTORY (tools/harness.py) -->

<!-- prettier-ignore-start -->

## Top level

The entry point, the root finder, and the two measurements that belong to no family.

| Script                      | W | Flags                                                                   | Shells out to |
| --------------------------- | - | ----------------------------------------------------------------------- | ------------- |
| `findroot.py`               |   |                                                                         |               |
| `harness.py`                |   | `--all --check`                                                         | bash, git     |
| `include_footprint.py`      |   | `--check --issues --json --per-file --src`                              |               |
| `pid_tune.py`               |   | `--autotune --kd --ki --kp --na --nb --out-max --out-min --png --sweep` |               |
| `test_findroot.py`          |   |                                                                         | python        |
| `test_harness.py`           | W |                                                                         |               |
| `test_include_footprint.py` | W |                                                                         |               |
| `test_pid_tune.py`          | W |                                                                         | python        |

## ci_tooling

One entry point for CI: `harness.py ci` passes the arguments to it as they are. Thus `harness.py ci help` is its whole surface.

| Script               | W | Flags     | Shells out to                         |
| -------------------- | - | --------- | ------------------------------------- |
| `ci.py`              |   | `--check` | clang-format, git, npx, python, shfmt |
| `ports.py`           |   |           |                                       |
| `submodules.py`      |   |           |                                       |
| `test_ci.py`         | W |           | python                                |
| `test_ports.py`      |   |           |                                       |
| `test_submodules.py` |   |           |                                       |

## check/ - fails CI, writes nothing

| Script                         | W | Flags                          | Shells out to                |
| ------------------------------ | - | ------------------------------ | ---------------------------- |
| `check_comments.py`            |   | `--files --save`               |                              |
| `check_coverage_xml.py`        |   |                                | git                          |
| `check_docs.py`                |   | `--all --strict`               |                              |
| `check_duplicate_symbols.py`   |   |                                |                              |
| `check_examples.py`            |   | `--verbose`                    |                              |
| `check_feature_needs.py`       |   |                                | gcc                          |
| `check_frame_specs.py`         | W | `--fix`                        |                              |
| `check_gate_proofs.py`         |   |                                |                              |
| `check_layering.py`            |   | `--baseline --list`            |                              |
| `check_libc.py`                |   |                                | gcc                          |
| `check_matrix_outputs.py`      |   |                                | python                       |
| `check_module_graph.py`        |   |                                |                              |
| `check_null_ctx.py`            | W | `--baseline`                   |                              |
| `check_owned_context.py`       |   | `--baseline`                   |                              |
| `check_secrets.py`             |   |                                |                              |
| `check_src_banned.py`          | W | `--all --baseline`             | git                          |
| `check_symbols.py`             |   | `--baseline --check --summary` |                              |
| `check_test_coverage.py`       |   | `--list --save`                |                              |
| `check_test_matrix.py`         |   | `--baseline`                   |                              |
| `check_tests_run.py`           |   |                                | git                          |
| `check_tests_skipped.py`       |   |                                |                              |
| `check_version_sites.py`       |   |                                |                              |
| `check_warnings.py`            |   |                                |                              |
| `check_web_assets.py`          |   |                                |                              |
| `compile_examples.sh`          | W | `--remote`                     | arduino-cli, rsync, sed, ssh |
| `own_findings.py`              | W |                                | git                          |
| `prove_fuzz.py`                | W |                                |                              |
| `prove_sanitizers.py`          | W |                                |                              |
| `prove_threads.py`             | W |                                |                              |
| `stamp_version.py`             | W | `--check --list --write`       |                              |
| `test_check_coverage_xml.py`   | W |                                | python                       |
| `test_check_feature_needs.py`  |   |                                |                              |
| `test_check_gate_proofs.py`    | W |                                |                              |
| `test_check_guards.py`         | W |                                | git, python                  |
| `test_check_layering.py`       | W |                                |                              |
| `test_check_libc.py`           | W |                                | python                       |
| `test_check_matrix_outputs.py` |   |                                |                              |
| `test_check_secrets.py`        | W |                                | git                          |
| `test_check_symbols.py`        | W |                                |                              |
| `test_check_tests_run.py`      |   |                                |                              |
| `test_check_tests_skipped.py`  | W |                                |                              |
| `test_check_warnings.py`       | W |                                |                              |
| `test_check_web_assets.py`     |   |                                |                              |
| `test_own_findings.py`         | W |                                |                              |
| `test_source_checks.py`        | W |                                |                              |

`check_frame_specs.py` writes only under `--fix`. `compile_examples.sh` builds on a remote host. Every guard here is reachable as `harness.py ci check <name>`.

## generate/ - writes into tracked files

| Script                                     | W | Flags                              | Shells out to |
| ------------------------------------------ | - | ---------------------------------- | ------------- |
| `decorate_changelog.py`                    | W | `--check`                          |               |
| `example_footprints.py`                    | W |                                    |               |
| `feature_budget.py`                        | W |                                    |               |
| `gen_api_flow.py`                          |   | `--check`                          |               |
| `gen_arduino_shims.py`                     | W | `--check`                          |               |
| `gen_build_opt.py`                         | W | `--check`                          |               |
| `gen_configurator.py`                      | W | `--check`                          |               |
| `gen_dep_graph.py`                         | W | `--build-dir --envs --merge --out` |               |
| `gen_doxygen_features.py`                  | W | `--check`                          |               |
| `gen_examples.py`                          |   | `--check`                          |               |
| `gen_feature_tables.py`                    |   | `--check`                          |               |
| `gen_features_page.py`                     | W | `--check`                          |               |
| `gen_features_tree.py`                     | W | `--check`                          |               |
| `gen_flag_deps.py`                         |   | `--check`                          |               |
| `gen_hardware_ref.py`                      |   | `--check`                          |               |
| `gen_interop_matrix.py`                    |   | `--check`                          |               |
| `gen_nav_groups.py`                        | W | `--check`                          |               |
| `gen_profile_primitives.py`                | W | `--check`                          |               |
| `gen_readme_intro.py`                      |   | `--check`                          |               |
| `gen_readme_sections.py`                   |   | `--check`                          |               |
| `gen_tools_inventory.py`                   |   | `--check`                          |               |
| `test_budget_and_hardware_generators.py`   | W |                                    |               |
| `test_example_and_changelog_generators.py` | W |                                    |               |
| `test_example_footprints.py`               | W |                                    |               |
| `test_feature_generators.py`               | W |                                    |               |
| `test_gen_api_flow.py`                     | W |                                    |               |
| `test_gen_arduino_shims.py`                | W |                                    |               |
| `test_gen_configurator.py`                 | W |                                    |               |
| `test_gen_flag_deps.py`                    | W |                                    |               |
| `test_gen_profile_primitives.py`           | W |                                    |               |
| `test_gen_readme_sections.py`              | W |                                    |               |
| `test_generators.py`                       | W |                                    |               |
| `test_readme_and_graph_generators.py`      | W |                                    |               |

Every one takes `--check` to assert that the tracked file already matches. CI uses that to detect drift. Reachable as `harness.py ci gen <name>`.

## coverage/

| Script                     | W | Flags                                                   | Shells out to        |
| -------------------------- | - | ------------------------------------------------------- | -------------------- |
| `branch_ids.py`            | W |                                                         |                      |
| `cmake_coverage.py`        |   | `--cc --envs --jobs --report-only`                      | cmake, gcovr, python |
| `conditions.py`            | W |                                                         |                      |
| `cov_gate.py`              | W | `--check --conditions --lower --record --report --root` |                      |
| `covmap.py`                |   | `--cov --limit --summary`                               |                      |
| `covplan.py`               | W | `--cov --json`                                          |                      |
| `dedupe_sonar_cov.py`      | W |                                                         |                      |
| `test_branch_ids.py`       | W |                                                         | gcc, gcovr           |
| `test_cov_gate.py`         | W |                                                         |                      |
| `test_coverage_scripts.py` | W | `--json`                                                |                      |
| `test_kept_coverage.py`    | W |                                                         |                      |

`test/harness.py run --coverage` writes the coverage report, for named envs or for the whole matrix. covmap, covplan and dedupe_sonar_cov read a report. Reachable as `harness.py ci cov <name>`.

## lib/ - imported, never run

| Script                    | W | Flags | Shells out to |
| ------------------------- | - | ----- | ------------- |
| `affected_common.py`      |   |       | git           |
| `baseline.py`             | W |       |               |
| `doc_region.py`           | W |       |               |
| `feature_taxonomy.py`     |   |       |               |
| `src_symbols.py`          |   |       |               |
| `test_affected_common.py` |   |       |               |
| `test_doc_region.py`      | W |       |               |

## sonar/

| Script                      | W | Flags               | Shells out to       |
| --------------------------- | - | ------------------- | ------------------- |
| `accept_style_conflicts.py` |   | `--dry-run`         |                     |
| `gen_compiledb.sh`          | W |                     | cmake, python3, sed |
| `merge_compiledb.py`        | W | `--baseline --root` |                     |
| `python_coverage.py`        |   |                     | python              |
| `test_sonar_scripts.py`     | W |                     | python              |
| `trim_coverage.py`          | W |                     |                     |

## assets/

| Script                      | W | Flags | Shells out to      |
| --------------------------- | - | ----- | ------------------ |
| `pack_favicons.sh`          | W |       | convert, tar       |
| `render_diagrams.sh`        | W |       | git, mmdc, python3 |
| `render_theme_previews.cjs` | W |       |                    |
| `svg_tooltips.py`           | W |       |                    |

## build/

| Script                          | W | Flags                                | Shells out to |
| ------------------------------- | - | ------------------------------------ | ------------- |
| `ccache_wrap.sh`                | W |                                      | ccache, pio   |
| `doxygen_config_filter.py`      |   |                                      |               |
| `gen_cmake.py`                  | W | `--check --quiet`                    | python        |
| `gen_modules.py`                |   | `--check --cycles --graph --unowned` |               |
| `gen_suites.py`                 | W | `--check --write`                    |               |
| `pio_link_each_time.py`         |   |                                      |               |
| `split_modules.py`              | W | `--go --list`                        |               |
| `test_doxygen_config_filter.py` | W |                                      |               |
| `test_gen_cmake.py`             | W |                                      | python        |
| `test_gen_modules.py`           | W |                                      | python        |
| `test_gen_suites.py`            | W |                                      | python        |
| `test_split_modules.py`         | W |                                      |               |

## crypto/ - generates test vectors and keys

| Script                          | W | Flags                                       | Shells out to |
| ------------------------------- | - | ------------------------------------------- | ------------- |
| `curate_crypto_vectors.py`      | W |                                             | git, openssl  |
| `gen_crypto_vectors.py`         | W |                                             |               |
| `gen_hkdf_sha384_vectors.py`    | W | `--check`                                   | openssl       |
| `gen_rsa_pss_vectors.py`        | W |                                             | openssl       |
| `gen_rsn_vectors.py`            | W | `--check`                                   |               |
| `gen_ssh_host_key.py`           | W | `--header --name --out-dir --symbol --type` |               |
| `gen_ssh_inflate_vectors.py`    | W | `--check`                                   |               |
| `gen_ssh_rsa_vectors.py`        | W |                                             |               |
| `gen_ssh_test_keys.py`          | W | `--if-absent`                               |               |
| `gen_tls_record_kat.py`         | W | `--check`                                   |               |
| `test_curate_crypto_vectors.py` | W |                                             | git           |
| `test_gen_crypto_vectors.py`    | W |                                             | python        |
| `test_kat_generators.py`        | W |                                             |               |
| `test_openssl_generators.py`    | W |                                             |               |

## dev_env/ - the conversion tools and the readers

| Script                     | W | Flags                                                                                                                    | Shells out to   |
| -------------------------- | - | ------------------------------------------------------------------------------------------------------------------------ | --------------- |
| `build_envs.sh`            |   |                                                                                                                          | pio             |
| `capsweep.py`              |   | `--quiet`                                                                                                                |                 |
| `capsweep_test.py`         | W |                                                                                                                          |                 |
| `codemask.py`              |   |                                                                                                                          |                 |
| `codemask_test.py`         |   |                                                                                                                          |                 |
| `commit.py`                |   | `--amend --dry --no-signoff`                                                                                             | git             |
| `commit_test.py`           |   |                                                                                                                          |                 |
| `gen_x509_fixture.py`      | W |                                                                                                                          | openssl         |
| `gen_x509_fixture.sh`      | W |                                                                                                                          | openssl, python |
| `gen_x509_fixture_test.py` |   |                                                                                                                          |                 |
| `move_code.py`             | W | `--anchor-after --anchor-before --append --back-over-comments --dry-run --dst --expect-end --expect-start --range --src` |                 |
| `move_code_test.py`        | W |                                                                                                                          |                 |
| `nodeset.py`               |   |                                                                                                                          |                 |
| `nsconv.py`                |   |                                                                                                                          |                 |
| `nsconv_test.py`           |   |                                                                                                                          |                 |
| `nsmap.py`                 | W | `--dry`                                                                                                                  |                 |
| `nsmap_test.py`            | W |                                                                                                                          | python          |
| `opcua_conform.py`         |   |                                                                                                                          |                 |
| `opcua_conform_test.py`    | W |                                                                                                                          |                 |
| `readclean.py`             | W | `--keep --legend`                                                                                                        |                 |
| `readclean_test.py`        | W |                                                                                                                          |                 |
| `shapeaudit.py`            |   | `--quiet`                                                                                                                |                 |
| `shapeaudit_test.py`       | W |                                                                                                                          |                 |
| `strip_comments.py`        | W | `--exclude --ext --go --no-header`                                                                                       |                 |
| `strip_comments_test.py`   | W |                                                                                                                          |                 |
| `uaspace.py`               |   |                                                                                                                          |                 |
| `uaspace_test.py`          | W |                                                                                                                          |                 |
| `uatree.py`                |   |                                                                                                                          |                 |
| `yank_includes.py`         | W | `--conditional --go --orphan`                                                                                            |                 |
| `yank_includes_test.py`    | W |                                                                                                                          |                 |

`nsconv.py`, `codemask.py` and `uaspace.py` are libraries. `gen_x509_fixture.py` is the second half of `gen_x509_fixture.sh`.

## dev_env/listener_queue/

| Script   | W | Flags | Shells out to |
| -------- | - | ----- | ------------- |
| `run.sh` | W |       | awk, cc, sed  |

## dev_env/pimpl_bench/

| Script     | W | Flags | Shells out to |
| ---------- | - | ----- | ------------- |
| `bench.sh` | W |       | awk, cc, gcc  |
| `sweep.sh` | W |       | awk, objdump  |

## git-hooks/

| Script                     | W | Flags | Shells out to                       |
| -------------------------- | - | ----- | ----------------------------------- |
| `add_cspell_words.py`      | W |       |                                     |
| `merge_dependabot.sh`      | W |       | gh, git                             |
| `post-commit`              |   |       | bash, git                           |
| `pre-commit`               | W |       | clang-format, git, npx, python, sed |
| `test_add_cspell_words.py` | W |       |                                     |

Installed when git points at the directory (`harness.py hooks install`), and never as a copy into .git/hooks. Thus the hooks that run are the tracked ones.

## psram/

| Script                          | W | Flags                                     | Shells out to |
| ------------------------------- | - | ----------------------------------------- | ------------- |
| `rebuild_arduino_core_psram.sh` | W | `--branch --core-dir --jobs --no-install` | git, sed      |

<!-- prettier-ignore-end -->

<!-- END GENERATED TOOLS INVENTORY -->

## See also

- [ci_tooling/README.md](ci_tooling/README.md) - the policy for adding tooling, and the
  prettier-fence collision every generator has to respect
- [../test/INVENTORY.md](../test/INVENTORY.md) - the same treatment for `test/`
