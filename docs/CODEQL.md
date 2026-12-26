# CodeQL static analysis

[CodeQL](https://codeql.github.com/) scans the C/C++ sources for security and quality issues.

## In CI

The [CodeQL workflow](../.github/workflows/codeql.yml) runs on each push and pull request to `main`,
and once a week. It is an **advanced** setup: it builds the database from a trace of a host/native
PlatformIO compile. The trace covers the code that is critical to security. That is the HTTP parser,
WebSocket, multipart, base64 / JSON, the SSH crypto stack, SNMP, and the protocol and codec services.
Then the workflow analyzes the database with the `security-and-quality` query suite, and the results
show under the **Security -> Code scanning** tab of the repository.

The workflow publishes a code scanning check with the name **`CodeQL`**. Make that context mandatory
in the branch protection rule or rule set for `main`. If the GitHub "default" code scanning is on for
C/C++, turn it off (Settings -> Code security -> Code scanning). Then this advanced workflow runs in
its place.

## Running locally

Make a database from a trace of a native build, then analyze it. Use the same set of environments as
the workflow, and thus the local coverage matches CI. `native_codeql` is the full application,
compiled with each feature flag on. Thus the trace covers the integration paths (the CSRF, lockout
and allowlist gates, and `permessage-deflate`) and the service modules, not only the core of each
feature:

```sh
codeql database create cpp-db --language=cpp \
  --command="pio test --without-testing -e native_codeql -e native_ssh \
    -e native_snmp_v3 -e native_inflate -e native_deflate -e native_coap \
    -e native_webdav -e native_modbus -e native_mqtt -e native_ws_client \
    -e native_http_client -e native_jwt"

codeql database analyze cpp-db \
  codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
  --format=sarif-latest --output=cpp.sarif --download
```

The native environments compile the host portable code: the parser, codec and software crypto paths.
The wrapper code for the ESP32 only (NVS, the crypto accelerators, the WiFi link) is a thin SDK adapter. The
trace does not cover it. A local run gives the same result as the hosted GitHub CodeQL run, byte
for byte. It has the same engine, the same suite and the same traced build.

## Findings

_Latest scan: the `security-and-quality` suite over the full set of CI environments (`native_codeql` +
10 protocol and codec environments), 2026-06-26. It analyzed 113 of 240 C/C++ files. A check against
the hosted GitHub CodeQL run shows the same result, byte for byte._

**No security (CWE) findings.** The memory safety queries (buffer overflow, integer overflow, use
after free, path injection, invalid pointer dereference and others) all ran, and they found nothing
in `src/`. The other results are quality and maintainability items of low severity. 11 are in `src/`,
and the rest are in the test code, the mock code and the third-party Unity headers.

### `src/` results and disposition

| Rule                             | Location                                                                                       | Disposition                                                                                                                                                                                                                                   |
| -------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cpp/unused-static-function`     | `src/network_drivers/presentation/http/http_parser/http_parser.c:40`                           | **False positive** - `fnv1a` is consumed at compile time by the `constexpr HASH_HTTP10` / `HASH_HTTP11` initializers. Thus no runtime call exists to see.                                                                                     |
| `cpp/constant-comparison`        | `src/network_drivers/presentation/http/sse/sse.c:79`                                           | **Benign** - the first `pos < rem` guard is trivially true (`pos == 0`, buffer non-empty); kept for defensive consistency with the later, real checks.                                                                                        |
| `cpp/constant-comparison`        | `src/server/security/auth_lockout/auth_lockout.c:105`                                          | **Benign (defensive)** - the `dur > (0xFFFFFFFFu >> 1)` overflow guard in the backoff loop is dead under the default `PROTOCORE_AUTH_LOCKOUT_MAX_MS` (the `>= MAX_MS` break fires first) but protects a pathologically large `MAX_MS` config. |
| `cpp/long-switch`                | `http_parser.c:187`, `src/network_drivers/presentation/ssh/ssh_server.c:39`, `websocket.c:279` | **Won't fix (style)** - protocol state machines / message dispatchers; a long `switch` is the clearest form.                                                                                                                                  |
| `cpp/poorly-documented-function` | `src/services/fieldbus/modbus/modbus.c:112`                                                    | **Won't fix (style)** - `protocore_modbus_process_pdu` is a function-code dispatcher (documented with a header comment); the heuristic dislikes the size / comment ratio.                                                                     |
| `cpp/loop-variable-changed`      | `network_drivers/application/webdav/webdav.c:166`                                              | **Intentional** - the percent-decode loop does `p += 2` to consume a `%XX` escape; standard and correct.                                                                                                                                      |

### Tests / mocks / third-party code (not production code)

`cpp/irregular-enum-init` (the third-party `Unity/unity_internals.h`), `cpp/stack-address-escape`
(`test/mocks/FS.h`, a test double), `cpp/offset-use-before-range-check` and the other `cpp/unused-*`
results (under `test/`). No action, because this is test code and third-party code.
