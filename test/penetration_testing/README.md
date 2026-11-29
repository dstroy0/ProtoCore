# Penetration test suite - a live adversarial tester

**What this is:** `pc_pentest.py`, a Python driver that uses only the standard library. It attacks a
**running** ProtoCore device, as a hostile client does. It checks the guarantees that keep a deterministic
device with no heap safe. It is the device companion of the host parser fuzzer (`env:native_pentest`, see
[`docs/PENTEST.md`](../../docs/PENTEST.md)).

## Authorized use only

This is an **active network attack tool**. It sends malformed traffic, traffic that is too large, and high volume traffic to the
target that you name. Run it **only** against a device that you **own**, or that you have **explicit,
written permission** to test.

Unauthorized access to a computer system, or interference with it, is a crime in most countries (US CFAA,
UK Computer Misuse Act, and equivalent laws). You, the operator, are the only person responsible to obey
the law and the scope of your permission. The software comes **as is, with no warranty and no liability**.
It is a defensive tool: use it for good.

The tool attacks nothing until you give `--authorized` (or type the confirmation phrase at the prompt).

## Why a separate live tool

The host fuzzer (`native_pentest`) proves that each **parser** is safe alone. It gives malformed bytes
directly to `http_parser_feed`, `coap_server_process`, `snmp_agent_process`, the BER/CBOR readers and each
other parser, away from the device. It checks that no fixed buffer has an overflow, and that each input goes
to a defined state. That is fast and reproducible, and it runs in CI.

But a real device is more than each parser. It has a fixed connection pool, the accept throttle and the
throttle for each IP, the auth lockout, TLS, and the removal of idle connections. It also has the strict
"no heap after `begin()`" guarantee. Those exist only on the wire. `pc_pentest.py` drives a board after the
flash, and checks the **live** behavior:

- **It fails closed** - a request that is too large or has errors gets 4xx, and never a crash.
- **It stays up** - after each attack, a correct request still works.
- **Its footprint does not change** - the free heap stays the same across the whole run.
- **Each defense works** - each throttle, the lockout and CSRF return the correct answers.

## The three oracles

The tool checks each attack against the same invariants that the device guarantees. It checks two of them
by itself around **each** test. Thus you get them also for an attack that checks nothing specific to a
protocol:

```python
# Liveness oracle - a legitimate GET / must still get a response.
def is_alive(tgt: Target) -> bool:
    r = http_request(tgt, "GET", "/", timeout=tgt.timeout)
    return r is not None and r.status > 0
```

```python
# Heap-drift oracle (the determinism promise): sample free heap before and after
# each attack; flag any drop beyond a 1% / 512-byte noise floor.
if res.heap_before and res.heap_after:
    drift = res.heap_before - res.heap_after
    thresh = max(512, res.heap_before // 100)
    if drift > thresh:
        res.add_finding(Severity.HIGH,
                        f"free heap dropped {drift} bytes ...")
```

The tool gets the heap value from the observability endpoint of the build. It tries the endpoints in
order, and reads the number from JSON **or** Prometheus text:

```python
HEALTH_PATHS = ("/health", "/stats", "/metrics", "/diag")
```

Thus if you build with `PROTOCORE_ENABLE_GUARDRAILS` (`/health`), `PROTOCORE_ENABLE_STATS` (`/stats`), or
`PROTOCORE_ENABLE_METRICS` (`/metrics`), you get the heap drift check at no cost. Without them, the tool
still runs, and reports `heap=n/a`.

Each attack checks the third oracle, **fail closed**, itself. For example, a request line that is too long
must return 414, and a wrong password must never return 200.

## Test selection by feature

Do not run the SNMP fuzzer against a build with no SNMP. The tool selects the applicable attacks in three
ways, from the least to the most manual control:

1. **Automatic detection (`--diag`)** - read the `/diag` endpoint of the device itself
   (`PROTOCORE_ENABLE_DIAG`), and turn on the matching attacks. `/diag` reports a `features` map and a
   `config` block. The tool maps each boolean to a flag. It uses the sizes (for example `MAX_CONNS`) to
   set the attack intensity:

    ```python
    DIAG_FEATURE_FLAG = {
        "websocket": "PROTOCORE_ENABLE_WEBSOCKET",
        "sse": "PROTOCORE_ENABLE_SSE",
        "multipart": "PROTOCORE_ENABLE_MULTIPART",
        "file_serving": "PROTOCORE_ENABLE_FILE_SERVING",
        "auth": "PROTOCORE_ENABLE_AUTH",
    }
    ```

2. **Give the flags (`--flags`)** - list the flags of your firmware build. Use it for each feature that
   `/diag` does not list (CoAP, SNMP, Modbus, TLS, each throttle, ...):

    ```sh
    --flags PROTOCORE_ENABLE_AUTH,PROTOCORE_ENABLE_ACCEPT_THROTTLE,PROTOCORE_ENABLE_COAP
    ```

3. **All (`--all`)** - run each attack whose port the tool can get to, whatever flags it detects. An
   attack on a protocol that the tool cannot get to gives `SKIP` itself, cleanly.

In addition, `--only` / `--skip` filter by **tag** or by **name**:

```sh
--only http,auth        # only HTTP and auth-tagged attacks
--skip coap,snmp,udp    # leave the UDP protocols alone
--only http_slowloris   # one attack by name
```

The tool includes an attack when all of the features that it needs are in the enabled set:

```python
if not run_all and atk.features and not atk.features.issubset(ctx.enabled_features):
    continue   # this build does not have the feature -> skip
```

## The attack catalog

Each attack names its category **tags** and the **features** that it needs. Then it gets a
`TestResult`, and fills it with a status and each finding. The attacks are in these groups:

| Group               | Attacks                                                                                           | Asserts                                           |
| :------------------ | :------------------------------------------------------------------------------------------------ | :------------------------------------------------ |
| HTTP limits         | `http_oversized_request_line`, `http_huge_content_length`, `http_header_flood`, `upload_oversize` | 414/413/clamp, bounded, no heap                   |
| HTTP framing        | `http_smuggling`                                                                                  | ambiguous TE/CL never accepted (no desync)        |
| HTTP availability   | `http_slowloris`, `http_conn_saturation`, `http_random_fuzz`                                      | pool caps, idle reap, server stays up             |
| Content / traversal | `http_path_traversal`, `range_fuzz`                                                               | no escape from the served root; 416 not overflow  |
| Defenses            | `accept_throttle_flood`, `per_ip_throttle`, `auth_bruteforce`, `auth_lockout`, `csrf_guard`       | throttle/RST, 401, 429+Retry-After, 403           |
| WebSocket / TLS     | `websocket_fuzz`, `tls_handshake`                                                                 | malformed upgrades survive; no deprecated TLS     |
| Binary protocols    | `coap_fuzz` (UDP), `snmp_fuzz` (UDP), `modbus_fuzz` (TCP), `opcua_fuzz` (TCP)                     | malformed PDUs answered or dropped, never a crash |

A typical module, path traversal, shows the shape. It sends a set of encoded escapes, and gives a finding
only if the filesystem actually leaks:

```python
@attack("http_path_traversal", ["http", "traversal"], ["PROTOCORE_ENABLE_FILE_SERVING"], "http",
        "../ and encoded traversal must never escape the served root.")
def a_traversal(ctx, res):
    probes = ["/../../../../etc/passwd", "/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
              "/..%2f..%2f..%2fetc%2fpasswd", "/....//....//etc/passwd"]
    for p in probes:
        r = http_request(ctx.target, "GET", p)
        if r and r.status == 200 and (b"root:" in r.body or b"/bin/" in r.body):
            res.fail(Severity.CRITICAL, "path traversal leaked filesystem content: " + p)
```

The `slowloris` module opens many half-open connections, and sends one byte at a time into each. Then it
asks the device if it still serves real traffic:

```python
for _ in range(n):
    s = socket.create_connection((tgt.host, tgt.http_port), timeout=tgt.timeout)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")  # headers, never terminated
    socks.append(s)
...
if not is_alive(tgt):
    res.fail(Severity.HIGH, "server stopped answering legitimate requests during slowloris")
```

Other than with `run_all`, each result also goes through the two global oracle checks in `run_attack()`. Thus
the tool finds a heap leak or a stopped server, also when the module itself found no problem.

## Read the results

Each finding has a severity (`INFO` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL`). A test is:

- `PASS` - the behavior of the device was safe (it failed closed, the defense worked, or it stayed up).
- `FAIL` - a finding of behavior that is not safe: a crash, a leak, a defense that did not work, or a
  traversal that worked.
- `WARN` - it ran, but the tool could not fully confirm the result. For example, the connection dropped
  with no status line, which can be a slot that the server released correctly.
- `SKIP` - not applicable to this build, or the tool could not get to the port.
- `ERROR` - the test harness itself had an error. The tool reports it, and the run continues.

The exit code of the process is **not zero when there is a finding**. Thus the tool works directly as a CI
gate, or in a `cron` job.

## Intensity, determinism and safety

- `--intensity {low,medium,high}` scales the connection counts, the iteration counts and the duration of each attack.
  Start with `low`. `high` is really aggressive (hundreds of connections, thousands of fuzz iterations).
- `--seed N` sets the seed of the PRNG. Thus a run, and each finding that it gives, comes again byte for
  byte.
- The tool puts a limit on its own concurrency (a bounded thread pool, a timeout on each socket). Thus it
  stresses the target as you want, and does not flood your whole network by error.

## Install and requirements

There is nothing to install: **only the Python 3.8+ standard library** (`socket`, `ssl`, `struct`,
`threading`, `concurrent.futures`, `json`, `argparse`). That matches the library rule of no dependencies,
and it runs on each system with Python.

## Usage

List all that the tool can do (it needs no target):

```sh
python3 pc_pentest.py --list
```

Detect the features from `/diag`, and run the applicable suite at medium intensity:

```sh
python3 pc_pentest.py --host 192.168.1.85 --diag --authorized
```

Give your flags explicitly (when `/diag` is off, or for features that are not HTTP):

```sh
python3 pc_pentest.py --host 192.168.1.85 \
  --flags PROTOCORE_ENABLE_AUTH,PROTOCORE_ENABLE_AUTH_LOCKOUT,PROTOCORE_ENABLE_ACCEPT_THROTTLE \
  --secure-path /admin --username admin --password hunter2 --authorized
```

Run all the attacks that can get to the device, hard, and save a report for a machine:

```sh
python3 pc_pentest.py --host 192.168.1.85 --all --intensity high \
  --json report.json --authorized
```

Attack the binary protocols on their own ports:

```sh
python3 pc_pentest.py --host 192.168.1.85 \
  --flags PROTOCORE_ENABLE_COAP,PROTOCORE_ENABLE_SNMP,PROTOCORE_ENABLE_MODBUS \
  --coap-port 5683 --snmp-port 161 --modbus-port 502 --authorized
```

### Key options

| Option                                                           | Meaning                                          |
| :--------------------------------------------------------------- | :----------------------------------------------- |
| `--host`                                                         | target IP / hostname (required unless `--list`)  |
| `--port` / `--https-port` / `--tls`                              | HTTP port, HTTPS port, run HTTP attacks over TLS |
| `--coap-port` / `--snmp-port` / `--modbus-port` / `--opcua-port` | protocol ports                                   |
| `--diag` / `--flags` / `--all`                                   | feature selection (auto / declared / everything) |
| `--only` / `--skip`                                              | filter by tag or attack name                     |
| `--intensity {low,medium,high}`                                  | how hard to push                                 |
| `--seed N`                                                       | PRNG seed for reproducibility                    |
| `--username` / `--password` / `--secure-path`                    | credentials + the route expected to need auth    |
| `--json FILE`                                                    | write a JSON report                              |
| `--authorized`                                                   | affirm permission (skips the interactive prompt) |
| `-v` / `--verbose`                                               | per-step logging                                 |

## Add an attack

An attack is one function with a decorator. Name its tags and the feature that it needs, and fill the
`TestResult`. The global oracle checks do the liveness and heap checks:

```python
@attack("my_attack", ["http", "fuzz"], ["PROTOCORE_ENABLE_THING"], "http",
        "One-line description of what must hold.")
def a_my_attack(ctx, res):
    r = http_request(ctx.target, "GET", "/thing")
    res.detail = f"status={r.status if r else 'none'}"
    if r and r.status == 200 and b"secret" in r.body:
        res.fail(Severity.HIGH, "leaked secret via /thing")
```

It can use the transport helper functions (`http_request`, `tcp_send_recv`, `udp_send_recv`) and the
`Context`. The `Context` has the target configuration, the RNG with its seed, the detected features and sizes, and
the intensity values.

## See also

- [`docs/PENTEST.md`](../../docs/PENTEST.md) - the full penetration test guide, with the host parser
  fuzzer (`env:native_pentest`) and the sanitizer runs.
- [`test/unit/src/network_drivers/application/smb/test_pentest/test_pentest.c`](../unit/src/network_drivers/application/smb/test_pentest/test_pentest.c)
    - the fuzz harness away from the device, which this tool adds to.
