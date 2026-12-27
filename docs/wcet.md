# Worst-case execution time

**Purpose:** State how long each entry of the library can run, and what bounds it.
**Scope:** Each function of `src/` that another source can call.

[The verification page](verification.md) has the other checks of the library. [The table of the entries](wcet.tsv) has one
row for each entry: the ceiling of each loop, and the formula of its worst case. `tools/ci_tooling/trace/wcet.py`
writes that table and the tables below from the machine code. CI fails where they differ.

## What the architecture guarantees

| Guarantee                                    | What it gives to the worst case                                                   |
| -------------------------------------------- | --------------------------------------------------------------------------------- |
| Each table has its size at compile time      | A loop over a table has a macro as its ceiling                                    |
| No call takes memory from a heap             | No entry waits for an allocator, and none has a search in it                      |
| The library has one monotonic clock, `Clock` | A wait gets its limit in milliseconds of that clock. A wait with no limit is open |
| No function has a variable list of arguments | Each call has a fixed cost to pass its arguments                                  |
| No `goto`, and no jump into a loop           | Each loop has one start. Thus the longest way through a function is a sum         |
| A function that calls itself has no formula  | The gate lists it as open. No formula hides a depth that nobody bounded           |

## The formulas

The worst case of an entry is a sum:

```
WCET(entry) = instructions + instructions of one turn * ceiling + calls + ms of the clock
```

| Term                           | What it is                                                                       |
| ------------------------------ | -------------------------------------------------------------------------------- |
| `23 + 17*MAX_WS_CONNS`         | 23 instructions one time, and 17 for each row of the table                       |
| `count`, `len`                 | A length that the caller gives. No macro bounds it, and it is thus a parameter   |
| `protocore_ws_send_frame`      | The worst case of that entry, which has its own row                              |
| `mmgr_memor_cpy`, `idemip_…`   | The worst case of a function of MMgr or idemIP. Their projects give it           |
| `(*on_message)`                | A call through a pointer: a callback of the application, or a table of functions |
| `PROTOCORE_SMTP_TIMEOUT_MS*ms` | A wait. It ends when `Clock` is past that limit                                  |

The last column of the table has the instructions and the waits of the entry itself, with the default size of each macro. The
compiler gives the sizes. A length of the caller stays there by its name.

A formula takes the longest way through each branch, whatever the data is. Where two ways are each the longest in one
term, the formula has the two of them. Thus it is never below the longest way.

## The ceiling of each loop

The tool reads the ceiling from the loop, as in `for (i = 0; i < MAX_CONNS; i++)`. A loop with another condition needs a
line in `tools/ci_tooling/trace/ceilings.txt`, with its ceiling and the reason. A loop with neither puts its entry on the
list `[open]`. That list gets longer only with a change of the file, which a reader of the commit sees.

A ceiling that a person wrote is a claim. `tools/ci_tooling/trace/turns.py` checks each claim. It writes a counter into
each loop, and the tests of the library then run with it. A turn past the ceiling ends the test with the name of the loop.
CI does that each night. A loop that no test enters has no check.

<!-- BEGIN GENERATED WCET -->

| What                         | Count |
| ---------------------------- | ----- |
| Entries of the library       | 2801  |
| With a formula               | 2775  |
| Open                         | 26    |
| Ceilings that a person wrote | 423   |

| Wait                                                               | Limit in milliseconds       | Reason                                                               |
| ------------------------------------------------------------------ | --------------------------- | -------------------------------------------------------------------- |
| `server/clock/clock.h:protocore_delay_us:1`                        | `(us/1000+1)`               | the caller gives the microseconds                                    |
| `services/net/smtp/smtp.c:plain_recv:1`                            | `PROTOCORE_SMTP_TIMEOUT_MS` | each wait for a reply has this limit                                 |
| `services/net/smtp/smtp.c:protocore_smtp_send:1`                   | `PROTOCORE_SMTP_TIMEOUT_MS` | the lookup of the name has this limit                                |
| `services/net/smtp/smtp.c:protocore_smtp_send:2`                   | `PROTOCORE_SMTP_TIMEOUT_MS` | the connect has the same limit as the lookup before it               |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:1` | `WSC_CONNECT_TIMEOUT_MS`    | the lookup of the name has this limit                                |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:2` | `WSC_CONNECT_TIMEOUT_MS`    | the connect has the same limit as the lookup before it               |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:3` | `WSC_CONNECT_TIMEOUT_MS`    | the answer of the server has the same limit as the connect before it |

These functions call themselves, and an entry that calls one of them is open: `arith_root`, `execute_selection_set`, `parse_selection_set`, `re_match`, `re_star`.

<!-- END GENERATED WCET -->

## The load of the processor

One worker runs `handle()`. It wakes at an event, or after `PROTOCORE_WORKER_POLL_TICKS` milliseconds at most. Its load is
the sum over each entry that a pass calls:

```
U = sum of (N(entry) * WCET(entry) * CPI / F) / T
```

| Term       | What it is                                                                       |
| ---------- | -------------------------------------------------------------------------------- |
| `N(entry)` | How many times a pass calls the entry. For one connection poll it is `MAX_CONNS` |
| `CPI`      | The cycles for one instruction. Measure it on the board with `Clock.cycles`      |
| `F`        | The frequency of the processor: 240 MHz on an ESP32-S3                           |
| `T`        | The time between two passes, in seconds                                          |

The library meets its time while `U` is below 1. The latency of an event is the time of the pass that is in work, and of
the pass that takes the event. An entry with a wait has no place in `handle()`: its limit is of milliseconds or seconds.
Call such an entry from a task that can wait.

## What these numbers are not

- A formula is an upper limit, and it can be far above the longest run. Where two loops go over one text, one in the other,
  the formula has the length of that text two times. The run goes over the text one time.
- A formula counts instructions. It is no time. A read from flash that is not in the cache takes many cycles, and the CPI
  has to have that in it.
- The machine code is that of GCC 13 for a 64-bit host, with its functions and loops as the source has them. The code of a board has other
  counts. The ceiling of each loop is the same, because it is of the source.
- The application owns the time of a callback, and the board owns the time of a driver. A formula has only their calls.
- No row has a measured time yet.
