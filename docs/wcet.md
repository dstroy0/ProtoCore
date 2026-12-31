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

Each ceiling has a class, which says what bounds it:

| Class      | What the ceiling is                                                                           |
| ---------- | --------------------------------------------------------------------------------------------- |
| `define`   | A macro, which a build can set or read                                                        |
| `constant` | A number that the algorithm has, such as the digits of a 32-bit number                        |
| `clock`    | A limit in milliseconds of the one monotonic clock                                            |
| `table`    | A value of a constant table of the library, such as the length of a cipher list               |
| `packet`   | The octets of an input that the function reads: a message, a text or a file, or a count in it |
| `config`   | A count that the application gives at its start, such as its routes                           |
| `caller`   | The octets or the items that the caller gives to a function that writes or computes           |
| `rows`     | The rows in use of a table whose size is a macro                                              |

A ceiling that a person wrote is a claim. `tools/ci_tooling/trace/turns.py` checks each claim. It writes a counter into
each loop, and the tests of the library then run with it. A turn past the ceiling ends the test with the name of the loop.
CI does that on each push. A loop that no test enters has no check.

<!-- BEGIN GENERATED WCET -->

| What                         | Count |
| ---------------------------- | ----- |
| Entries of the library       | 2958  |
| With a formula               | 2933  |
| Open                         | 25    |
| Ceilings that a person wrote | 495   |

| Class of a loop | Loops of `src/` |
| --------------- | --------------- |
| `define`        | 444             |
| `constant`      | 263             |
| `clock`         | 10              |
| `table`         | 19              |
| `packet`        | 335             |
| `config`        | 51              |
| `caller`        | 200             |
| `rows`          | 48              |

| Wait                                                               | Limit in milliseconds              | Reason                                                               |
| ------------------------------------------------------------------ | ---------------------------------- | -------------------------------------------------------------------- |
| `server/clock/clock.h:protocore_delay_us:1`                        | `(us/1000+1)`                      | the caller gives the microseconds                                    |
| `services/net/http_client/http_client.c:exchange:1`                | `PROTOCORE_HTTP_CLIENT_TIMEOUT_MS` | the lookup of the name has this limit                                |
| `services/net/http_client/http_client.c:exchange:2`                | `PROTOCORE_HTTP_CLIENT_TIMEOUT_MS` | the connect has the same limit as the lookup before it               |
| `services/net/http_client/http_client.c:exchange:3`                | `PROTOCORE_HTTP_CLIENT_TIMEOUT_MS` | the answer has the same limit as the connect before it               |
| `services/net/smtp/smtp.c:protocore_smtp_send:1`                   | `PROTOCORE_SMTP_TIMEOUT_MS`        | the lookup of the name has this limit                                |
| `services/net/smtp/smtp.c:wire_recv:1`                             | `PROTOCORE_SMTP_TIMEOUT_MS`        | each wait for a reply has this limit                                 |
| `services/net/smtp/smtp.c:wire_up:1`                               | `PROTOCORE_SMTP_TIMEOUT_MS`        | the connect and the handshake have this limit                        |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:1` | `WSC_CONNECT_TIMEOUT_MS`           | the lookup of the name has this limit                                |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:2` | `WSC_CONNECT_TIMEOUT_MS`           | the connect has the same limit as the lookup before it               |
| `services/net/ws_client/ws_client.c:protocore_ws_client_connect:3` | `WSC_CONNECT_TIMEOUT_MS`           | the answer of the server has the same limit as the connect before it |

These functions call themselves, and an entry that calls one of them is open: `arith_root`, `execute_selection_set`, `parse_selection_set`, `w_field_errors`.

<!-- END GENERATED WCET -->

## The measured time

The column `worst time seen` has the longest time that a test saw, and the name of that test. The clock is the monotonic clock
of the host, `CLOCK_MONOTONIC`. `tools/ci_tooling/trace/measure.py` makes the numbers:

1. One run of a test program measures the functions of one call depth. Each of them reads the clock at its start and at its
   end. The next runs take the next depth.
2. Each test program runs five times for each depth. The time of a call is its least one, and thus the interrupts of the machine go out.
3. The time of an entry is the most of its calls, over all test programs.

| What             | On this table                                                                                                |
| ---------------- | ------------------------------------------------------------------------------------------------------------ |
| The machine      | Intel Core i7-5960X, Ubuntu 24.04 in WSL 2                                                                   |
| The compiler     | GCC 13 with `-O2`                                                                                            |
| The clock        | It moves in steps of about 100 ns. A time of one step or less has the word `below`                           |
| In the time      | The functions that the entry calls, the callbacks of the test, the board functions of the host               |
| Also in the time | A count at each function inside, of some nanoseconds. Thus a time can be too long, and it is never too short |

The count makes a time much too long in one case alone: an entry that calls small functions hundreds of thousands of times.
`dnc_stream` shows 5.6 ms in a test that reads its input 200,000 times, and that whole test program takes 1.7 ms with no count in it.

A measured time is no bound. A test with other data can take longer.

## The measured time on a board

The column `worst time on an ESP32-S3` has the longest time that a bench or a unit test saw, and the name of that bench or suite. The clock is
the cycle counter of the processor. The program is `test/performance_benching/worst`, and `tools/ci_tooling/trace/board.py` reads
the lines that it writes:

1. The program runs each op of each bench and each unit test one time for each call depth. One run measures the functions of one
   depth.
2. Each measured call starts with an empty cache. Thus each line of its code and of its constants comes from the flash.
3. No interrupt comes into a measured call, and one core runs. The time of an interrupt and of the other core is not in the number.
4. The time of an entry is the most of its calls, over each bench and each suite. One run measures 1000 calls at most.
5. The board starts again before each bench and each suite. A test that stops the board does not run again, and the suite goes on
   without it.
6. At its start the board measures a wait of 24,000 cycles. The tool refuses each time of a board that gives a wrong number for it.

| What             | On this table                                                                                                   |
| ---------------- | --------------------------------------------------------------------------------------------------------------- |
| The board        | ESP32-S3 at 240 MHz, with its flash at 80 MHz in the QIO mode. The code and the data are not in the PSRAM       |
| The compiler     | GCC 14.2 of ESP-IDF 5.5.5 with `-Os` and LTO                                                                    |
| In the time      | The functions that the entry calls, and the functions of the bench that the entry calls                         |
| Also in the time | A count at each function inside, of some tens of cycles. Thus a time can be too long, and it is never too short |

An entry that nothing calls has the word `none`. A suite that needs a part of the host does not run on the board. A bench has small inputs, and the ceiling of each loop tells how the time grows with
a larger input.

To measure again, connect an ESP32-S3 with a flash of 16 MB:

```sh
python -m tools.ci_tooling.trace.board --suites
python -m tools.ci_tooling.trace.board --sheet build/worst/sheet core_crc native_crc
idf.py -C test/performance_benching/worst -B build/worst/image -DWORST_SHEET=build/worst/sheet build flash monitor
python -m tools.ci_tooling.trace.board --nm xtensa-esp32s3-elf-nm build/worst/image/bench_worst.elf LOG --write
```

The first command lists each suite that a board can run. The sheet has the names for one image, and one
image does not have the memory for all of them. Give the program and the log of each image to the last command.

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
- A board of another kind has other times. The column of the board is of the ESP32-S3 alone.
