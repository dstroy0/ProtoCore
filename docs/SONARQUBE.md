# SonarQube / SonarCloud analysis

SonarCloud analyzes this repository. The code base is C, and thus the analysis runs **in CI** (a GitHub
Actions workflow), and not as the "Automatic Analysis" of SonarCloud. The automatic analysis cannot
analyze C, because it has no build to observe. The C analyzer needs a **compilation database**
(`compile_commands.json`), which tells how the compiler builds each source file.

## One-time setup

1. **Turn off Automatic Analysis.** In the SonarCloud project, go to _Administration -> Analysis Method_,
   and turn Automatic Analysis **off**. If it stays on, SonarCloud rejects the CI scan with the error "you
   already have automatic analysis running".
2. **Add the token.** Make a SonarCloud `_user/project` token_, and add it as the repository secret
   **`SONAR_TOKEN`** (Settings -> Secrets and variables -> Actions). The SonarCloud scan (part of the
   [Test & Analyze workflow](../.github/workflows/test-report.yml)) does nothing until this secret exists.
3. **Check the keys.** Make sure that `sonar.projectKey` and `sonar.organization` in
   [`sonar-project.properties`](../sonar-project.properties) match your SonarCloud project (SonarCloud ->
   _Information_). This project publishes under the bare name `ProtoCore`, and not under the GitHub import
   convention of SonarCloud (`<owner>_<repo>`). The organization does follow it (`<owner>`). The quality
   gate status image in the README builds its URL from the project key. Thus if you change one, change the other.

## How the compilation database is built

No single build turns on all the `PROTOCORE_ENABLE_*` flags of
[`src/protocore_config.h`](../src/protocore_config.h). The compiler builds a source file behind a feature flag only in
the environment whose flag turns it on.

To give Sonar a command for **each** file,
[`tools/ci_tooling/sonar/gen_compiledb.sh`](../tools/ci_tooling/sonar/gen_compiledb.sh) runs
`pio run -t compiledb` for each native environment. Then
[`tools/ci_tooling/sonar/merge_compiledb.py`](../tools/ci_tooling/sonar/merge_compiledb.py) combines the
parts of each environment into one `compile_commands.json`. The first environment that builds a file
wins.

The CI workflow runs this, and thus the absolute `directory` of the database matches the checkout of the
runner. Git ignores `compile_commands.json` itself.

Run it locally in the same way, with PlatformIO on `PATH`:

```bash
bash tools/ci_tooling/sonar/gen_compiledb.sh   # writes ./compile_commands.json
```

**A note on cost.** To combine each environment, the job does one `compiledb` build for each native
environment. That is the slow part of the CI job, and the PlatformIO cache makes a second run faster. If
that is too slow, a single build with all features is faster, but slightly less complete.

## Test coverage (%)

SonarCloud does not run the tests. It only shows the coverage from a report that you import. Thus without
a report, it shows **0%**.
[`tools/ci_tooling/coverage/gen_coverage.sh`](../tools/ci_tooling/coverage/gen_coverage.sh) builds and runs
the native Unity test environments with gcov instrumentation (`-fprofile-arcs -ftest-coverage -lgcov`, into
a separate `.pio_cov` build directory).

It writes **one gcovr `tracefile` for each environment**. Then it combines them with
`gcovr --add-tracefile` into `coverage.xml` (the generic coverage format of SonarQube, for `src/` only).
The split by environment is necessary. In a single pass, gcov cannot combine **the same source, compiled
with different `-D` flags**, across environments, and it stops with a worker exception.

Thus gcovr reads each environment from its own build directory, and the script combines the reports after
that. A line has coverage if it has coverage in one environment. The scan reads the result through
`sonar.coverageReportPaths=coverage.xml`.

Git ignores `coverage.xml`, `coverage_reports/` and `.pio_cov`, and the CI job makes them again. Run it
locally with `bash tools/ci_tooling/coverage/gen_coverage.sh`, or give a subset of environment names as
arguments. The coverage run does not include the ThreadSanitizer environment, because tsan and gcov do not
work together. The step makes the CI job approximately two times longer, because it runs each test
environment on top of the build of the compilation database.

SonarCloud reports ~68% line coverage. That is lower than the ~84% of gcovr over the files of the native
build. The reason is that SonarCloud also counts the files for the ESP32 or the platform only, which the
native tests cannot build. They are TLS, mDNS, OTA, the lwIP adapter layers and the route registration
functions, and they count as files with no coverage. A coverage part from the ESP32 cross toolchain would make the number
higher.

## Analyzed-file coverage

The combined database covers each source file that the host (native) toolchain builds. The small number
of files that it does not cover are for the ESP32 or the platform only, and no native build includes them.
They are the TLS engine (`tls.c`), the lwIP data link and network adapter layers, and the ESP-IDF mDNS/OTA
services. They also include the TCP client, and the route registration functions of the dashboard, gpio
and partition features.

To analyze those too, add an ESP32 `compiledb` part (with the cross toolchain) to the combined database.
That needs the `espressif32` toolchain in the CI job.

## Code smells and the quality profile

Most of the "code smells" that SonarCloud reports come from a small number of rules. Those rules go
against the **documented design of this library**. Thus they are noise here, and
not defects.

Remove them with a custom SonarCloud quality profile, or mark them all as "Won't Fix". Do not change the
code for them. A change would break the guarantees of the design:

| Rule                | Name                               | Why it does not apply here                                                          |
| ------------------- | ---------------------------------- | ----------------------------------------------------------------------------------- |
| `cpp:S5028`         | Macros should not define constants | The whole compile-time feature/config system is `#define` (zero cost, `#if`-gated). |
| `cpp:S5945`         | C-style array should not be used   | Zero-heap: every buffer is a fixed C array; no `std::array`/STL.                    |
| `cpp:S5421`         | Non-const global variables         | Static pools (`conn_pool`, ...) are the static-allocation model.                    |
| `cpp:S5205`         | Function pointers as parameters    | Callbacks are raw function pointers on purpose (`std::function` heaps).             |
| `cpp:S3642`         | Scoped enumerations should be used | Plain enums for C-ABI / terse embedded style.                                       |
| `cpp:S5827`/`S5826` | "auto" should be used              | The codebase prefers explicit types (see the coding-style guide).                   |
| `cpp:S1659`         | One variable declaration per line  | Stylistic; conflicts with the terse style.                                          |

The other smells need a look, case by case, but most of them come from the design:

- `cpp:S995` (const pointer parameters) is partly real const correctness.
- `cpp:S134`/`cpp:S3776` (`deep nesting` / cognitive complexity) find the dispatch parser of each
  protocol. There, a flat switch is the clearest structure.
- `cpp:S5813` (use `strnlen`) has no source in `src/`, because `src/` does not use `strlen`
  ([SRCBANNED.md](SRCBANNED.md) #1).

### Triage on the free plan

The free and public SonarCloud plan cannot give a custom quality profile to the project. Thus you cannot
simply turn off the rules that go against the design, and you must mark each open issue separately.
[`tools/ci_tooling/sonar/accept_style_conflicts.py`](../tools/ci_tooling/sonar/accept_style_conflicts.py)
does that by itself.

It moves the style rules that go against the design to **Accepted** (won't fix). It moves a few items that a proof
shows are not issues to **False Positive**, each with a justification. An example is a `strncpy` that an
explicit NUL terminator always follows. Another example is a comment that gives the fields of a protocol.

It leaves the real reviewer signals open, by design: `cpp:S134`, `cpp:S3776`, `cpp:S107` and `cpp:S5813`.
New code gets the same style rules again. Thus run it again after a scan:

```sh
SONAR_TOKEN=<token> python -m tools.ci_tooling.sonar.accept_style_conflicts --dry-run  # preview
SONAR_TOKEN=<token> python -m tools.ci_tooling.sonar.accept_style_conflicts            # apply
```

The code always fixes a real `BUG` / `VULNERABILITY` finding at the source, and never marks it.
