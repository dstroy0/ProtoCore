# Performance tuning

How to set the size of the worker model for a given load, with no loss of the deterministic guarantees
of the library. These are no heap after `begin()`, a fixed size for each buffer, and latency with a bound. Each setting here is a compile
time setting. The default build is the deterministic path that the tests cover. Thus change these only
when you have a specific reason.

**Do you prefer a UI?** The [interactive build configurator](https://dstroy0.github.io/ProtoCore/configurator.html)
lets you select features, set each value, and copy out the `build_flags` / `#define`s. The build makes it
from `src/protocore_config.h`, and thus it always matches the library.

## The execution model in one paragraph

The server runs in one or more FreeRTOS worker tasks for that purpose, and not in the `loop()` of the
user. Each worker owns a separate part of the connections (connection `i` -> worker
`i % PROTOCORE_WORKER_COUNT`), and its own event queue and work arena. Thus no two workers ever touch the
same state. There are no locks on the hot path. That holds the latency in a bound (deterministic), while
each core runs separate connections in parallel.

A worker waits on its FreeRTOS task notification. It wakes at the moment that an event, or a callback that
waits, goes into its queue. Thus the event latency does not depend on the interval of the idle sweep.
`PROTOCORE_WORKER_COUNT == 1` (the default) is the single pipeline, byte for byte.

Each callback that runs on the stack task of idemIP (which shares Core 0 with WiFi) stays minimal. The
code copies a received segment into the ring of the connection as one block, with a single SPSC publish. Then it
puts one event in the queue.

## The memory model

Each byte that the library owns is BSS. The linker allocates it, the C run time sets it to zero, and the
library never takes it from the heap after `begin()`.

**Each bound is in two places: at the input, and in `mmgr`.** A length has its bound where the bytes come
into the library. The receive path refuses a segment that does not fit the ring, and it never cuts it.
Each parser after that carries an explicit run length, and does not scan for a terminator (`src/` does
not use `strlen`).

The secure pool and the plaintext pool below put the bound on the work memory. Nothing between those two points makes a bound
again. Thus the footprint is a number that you can calculate before you flash, and not a property that
you measure after.

Thus the work memory is not a buffer for each feature. It is the **secure pool** and the **plaintext pool**. Both use the same mechanism
(`LocusCarcerum`, `locus_carcerum/locus_carcerum.h`), two times, with one arena for each partition. That is
one for each worker, and also the ghost, the arena of the library itself.

| Pool                                      | Holds                                                    | Reclaim                                                                                  |
| ----------------------------------------- | -------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| plaintext (`server/core/worker/worker.h`) | transient bytes that are not secret                      | `protocore_plain_guard()->buf_release(cell, protocore_plain_owner())`, one for each cell |
| secure (`server/core/worker/worker.h`)    | key material: shared secrets, private scalars, schedules | same, and **the release wipes** before the position moves                                |

The secure pool and the plaintext pool are different in exactly one thing. The release of a secure borrow sets the region to zero
before it becomes available again. Thus a secret cannot stay after its borrow. That makes the rule part of
the structure, and not a discipline that each caller must remember on each return path.

The regions are also separate. Thus `protocore_secure_guard()->who_owns_buf()` and
`protocore_plain_guard()->who_owns_buf()` can never both be true, by construction. A plaintext function can
never accept a secure borrow, with no tags and no metadata for each allocation.

The life of the bytes does not select the pool. Each pool carries a borrow with a long life, or a borrow
with a short life. The only question is whether the bytes are secret.

### Borrowing

```c
uint8_t *k = protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AES128GCM_KEY_LEN, protocore_secure_owner());
/* ... use k ... */
protocore_secure_guard()->buf_release(k, protocore_secure_owner()); /* wipes, then reclaims */
```

The caller asks for RAM and gets a pointer, and **the RAM is always there**. A call site has no
branch to write for a closed failure, because the build set the size before the compiler ran. The second argument
is the owner of the cell. The release controls the life of the cell. On the secure side, the release also
sets the cell to zero. The release does not handle a failure, because that failure cannot occur.

The alignment is a **condition that the core sets**, and not a favor that it does. The core publishes what
it gives: storage of a span that it states, at an alignment that it states, for a life that it states. A vendor backend meets
those conditions, or it does not ship.

The requirement goes in that direction, and `test/core_setup/` settles it. That is the only place that
names a vendor type at all. The backend has `static_assert`s that its context fits the span and meets the
alignment. Thus a vendor header that changes below the core fails the build there, with its name. It does
not become a surprise at run time in the core.

Because each backend meets those conditions, **the core does what it says**. The pointer is always there,
the footprint is a number that you calculated before the flash, and no call site has a check to write.

A user writes
`protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_WORK_AES128GCM, protocore_secure_owner())`, and
that is all. The macro sets the size, the backend already meets the requirement, and the point of use
states neither again.

The base of the arena itself follows the same argument, one level down. The pool sets the alignment of each
allocation offset. Thus the base must already meet the most strict alignment that a caller can ask for. As a usual
structure member, it would get only 8. Thus the code gives it `_Alignas(32)` where the storage lives,
and states it once. No borrow has to hope that the base is good enough.

C does not do this for you. On the secure side, **each** return path must get to
`protocore_secure_guard()->buf_release()`. The early return paths for a malformed message from a
peer must get to it too. The release sets the bytes to zero.

### Every TU precomputes, and mmgr knows

The pool sizes are not numbers that somebody selects. Each translation unit calculates its span before the
build: the worst case number of bytes for a borrow in a single call. It gives that span as a
`PROTOCORE_WORK_<MODULE>` constant in [`protocore_config.h`](../src/protocore_config.h). That is the only
place that can see each span, because each module header includes it.

**Thus `mmgr` knows the span of each TU before the build runs.** Nothing gives it a request at run time
and asks if it fits. The set of each span that it gets is an input to its size. Thus the pointer is always
there, and there is nothing to check.

**The build also knows each address before the run.** A module states a span. It never states an offset,
and thus nothing connects one module to another. But `mmgr` turns that set of span values into a layout
at compile time. That makes the base of each TU a constant, which the build sets before each bump at run time.

The time domain can prove that two TUs are never live at the same time. Then they get the _same_ base.
That overlap is the reason why the peak concurrent number is smaller than the sum. It costs nothing,
because the build already knew that the two are never live together.

A borrow goes to a known address in known storage. There is no search and no free list. There is also no
fragmentation, and the device makes no layout decision while it runs.

**The module that owns each structure proves its span**, with a
`static_assert(sizeof(X) <= PROTOCORE_WORK_X)`. When a work set becomes larger than its declaration, the
build fails, and names it. It never uses all of a pool at run time. The declaration and the truth cannot
drift apart.

These are sizes, and not an offset each. Nothing connects one module to another. Each is a term, the order is not
important, and a new module moves nothing else.

The secure pool and the plaintext pool then combine those terms in different ways, because their time domains are different:

- **Secure: the sum.** A strict upper bound, which is correct for each way that those work sets can be
  inside one another. A depth value is correct only while the call graph does not change. The sum is
  certain, for the cost of a small amount of extra space.
- **Plaintext: the peak concurrent.** A worker runs one event to its end before the next, and it owns a
  separate part of the connections. A dispatch does HTTP _or_ WebSocket _or_ SSH, and never two at the same
  time. The build knows the time domain, and thus the maximum is a stated fact. When those work sets overlap
  in one arena, the peak RAM is lower, and the guarantee stays the same.

Feature flags control both. A build pays only for the code that it compiled.

## Knobs

| Macro                               | Default                            | What it does                                                                                                                                                                                                                                                               |
| ----------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PROTOCORE_WORKER_COUNT`            | 1                                  | Number of worker tasks. `> 1` partitions connections across cores. Must be `<= MAX_CONNS`.                                                                                                                                                                                 |
| `PROTOCORE_WORKER_CORE`             | 1                                  | Core that worker 0 pins to; worker `k` pins to `(PROTOCORE_WORKER_CORE + k) % cores`.                                                                                                                                                                                      |
| `PROTOCORE_WORKER_TASK_PRIORITY`    | 5                                  | FreeRTOS priority of the worker task(s).                                                                                                                                                                                                                                   |
| `PROTOCORE_WORKER_TASK_STACK`       | 8192                               | Per-worker task stack (bytes). A build guard requires `>= PROTOCORE_WORKER_STACK_RSA_MIN` when OIDC or SSH is enabled (RSA-2048 verify needs ~7 KB).                                                                                                                       |
| `PROTOCORE_WORKER_STACK_RSA_MIN`    | 8192                               | Enforced floor for `PROTOCORE_WORKER_TASK_STACK` once an RSA-2048 verifier (OIDC/SSH) is compiled in. Lower it only if you marshal RSA verifies off the worker.                                                                                                            |
| `PROTOCORE_WORKER_POLL_TICKS`       | 1                                  | Idle-sweep block timeout (ticks). Events wake the worker immediately regardless; this only sets how often an idle worker wakes to run the timeout sweep.                                                                                                                   |
| `EVT_QUEUE_DEPTH`                   | `MAX_CONNS * 4` (32)               | Per-queue event entries; follows `MAX_CONNS`. A raised pool never trips the `>= MAX_CONNS * 4` guard. Raise it to absorb larger connection bursts.                                                                                                                         |
| `MAX_CONNS`                         | 8                                  | Connection pool size. The hard ceiling on concurrent connections.                                                                                                                                                                                                          |
| `PROTOCORE_PLAINTEXT_BODY_ROOM`     | 10240                              | The room for each body that waits for the send window of its connection. A body with no room gives an error answer.                                                                                                                                                        |
| `PROTOCORE_SSH_MAX_CHANNELS`        | 1                                  | SSH channels for each connection of the server, for sessions and for tunnels.                                                                                                                                                                                              |
| `PROTOCORE_SSH_MAX_SESSIONS`        | 1, or 2 with more than one channel | Session channels for each connection. Each one adds its window to the memory of the connection.                                                                                                                                                                            |
| `PROTOCORE_SSH_SESSION_WINDOW`      | `2 * SSH_PKT_BUF_SIZE` (4096)      | Receive window of a session channel (bytes). A larger window makes an upload quicker, and each connection larger.                                                                                                                                                          |
| `PROTOCORE_SSH_HELD_REQUESTS`       | 1024                               | Room for the requests that arrive in a key exchange (bytes).                                                                                                                                                                                                               |
| `SSH_CHAN_WINDOW`                   | 32768                              | Largest receive window of a tunnel channel (bytes). The free room of its socket is the other limit.                                                                                                                                                                        |
| `PROTOCORE_SSH_CLIENT_MAX_CHANNELS` | 4                                  | Tunnels that the SSH client carries at a time.                                                                                                                                                                                                                             |
| `PROTO_WORD_BITS`                   | 32                                 | The target's natural register width. Every narrow value is carried in it and truncated at the boundary, because arithmetic narrower than the register costs the mask that keeps the unused half correct. Must be 16, 32 or 64.                                             |
| `PROTO_INDEX_BITS`                  | 32                                 | Width of `proto_idx`, which is every offset, length and capacity the library declares (never `size_t`, whose width is inherited from the pointer and so differs between a device build and the host test). Must be 16 or 32, and `<= PROTO_WORD_BITS`.                     |
| `PROTO_SWAR_BITS`                   | `PROTO_WORD_BITS`                  | Width of the lane carrier the byte-parallel scans and compares work in (`mmgr/swar.h`). Must be 8, 16, 32 or 64 and `<= PROTO_WORD_BITS` - a wider carrier is synthesized from halves and is slower than the width it decomposes into. 8 degenerates to one lane per word. |

## Feature buffer & limit knobs

Each setting of a feature is in one place, which [`src/protocore_config.h`](../src/protocore_config.h)
includes. The settings are buffer sizes, table depths, message limits and threshold values. They are in the
section **`Feature knobs (grouped and gated by feature)`**, at the end of
[`src/config/features/feature_en_error.h`](../src/config/features/feature_en_error.h). You never have to open
a feature header to change one.

Each is a default that you can change. Thus you set a new value in your `build_flags` (for example
`-D PROTOCORE_OPCUA_READ_MAX=16` or `-D PROTOCORE_GQL_MAX_DEPTH=8`), and the module that owns it uses it.
The `PROTOCORE_ENABLE_*` flag of its feature contains each group. A setting exists only when the build
includes that feature.

Some constants are _not_ settings, by design, and they stay beside their code. These are the constants
that a protocol or an algorithm fixes. They are the wire opcode values, magic bytes, and crypto digest and
block sizes. They also include the PDU and field widths that a specification sets, and the
`deflate`/`inflate` work sizes that a `static_assert` connects to the table layout. A change to them breaks the conformance on the wire, and thus they are not settings.

## Board profiles (per-variant defaults)

The default sizes above are not one flat set. Think of one flat set, made for the smallest DRAM limit of
the classic ESP32. It would give a board with much more RAM or flash the same small numbers. Thus
[`src/ports/board_profiles/`](../src/ports/board_profiles/) puts the default values in layers, along three separate
axes. [`board_profile.h`](../src/ports/board_profiles/board_profile.h) selects them, and
`protocore_config.h` includes it first:

- **Chip**: one file for each ESP-IDF die.
    - `classic_defaults.h` (ESP32) is beside `board_profile.h`. Under
      [`src/ports/board_profiles/esp/`](../src/ports/board_profiles/esp/) are the `s2` / `s3` / `c2` / `c3` / `c5`
      / `c6` / `c61` / `h2` / `p4` `_defaults.h` files. There are also the early targets `s31` / `h4` /
      `h21` (in the ESP-IDF `master` only).
    - `CONFIG_IDF_TARGET_*` selects one by itself. The classic ESP32 and the host builds use the classic
      minimum.
    - Each holds the sizes for its die, and its hardware crypto flags: `PROTOCORE_HW_AES` / `_SHA` /
      `_RSA` / `_ECC` / `_ECDSA` / `_HMAC` / `_DS`. These are really different across the dies. For
      example, C2/C61 have no AES peripheral for general use and no RSA/MPI, C6 has no ECDSA, and H4 has no
      RSA/DS.
    - `engine_profile.h` states the engines that idemIP uses on each die: `IDEMIP_SHA_ENGINE`, `IDEMIP_AES_ENGINE` and
      `IDEMIP_MODN_ENGINE`. Set one to 0 to run that part in software.
    - Thus put a hardware path behind the specific flag, and never behind "it is an ESP32". The values
      follow the `soc_caps.h` of ESP-IDF for each target.
- **PSRAM size**: `esp/2mbpsram.h` / `4mbpsram.h` / `8mbpsram.h` / `16mbpsram.h` / `32mbpsram.h`. A given
  chip ships with PSRAM or without it, and thus this is an axis of its own. It makes each pool in RAM
  larger.
- **Flash size**: `esp/2mbflash.h` / `4mbflash.h` / `8mbflash.h` / `16mbflash.h` / `32mbflash.h`. It is
  also separate, and it is for the sizes that flash holds.

An `#ifndef` guard is around each profile default. Thus the order of precedence is that _the first
definition wins_:

```
your -D / build_opt.h override  >  PSRAM profile  >  flash profile  >  chip profile  >  classic floor
```

Nothing here changes a value that you set yourself. The classic ESP32 gets exactly its classic numbers,
and thus no current board gets worse. A larger variant no longer stops at the limit of the smallest one.

The profiles control the edge cache and mesh pool sizes now (`PROTOCORE_EDGE_CACHE_SLOTS`,
`PROTOCORE_EDGE_BODY_MAX`, `PROTOCORE_EDGE_FETCH_SLOTS`, `PROTOCORE_MESH_MAX_PEERS`,
`PROTOCORE_MESH_MAX_CONNS`). More size settings go into the profiles later.

The code finds the chip by itself. It cannot get a reliable value for the PSRAM and flash size from the Arduino core.
Thus set them for your board (their default is "none / smallest"):

```ini
; platformio.ini - an S3 with 8 MB PSRAM and 16 MB flash
build_flags = -DPROTOCORE_PSRAM_MB=8 -DPROTOCORE_FLASH_MB=16
```

ESP-IDF builds fill in both by themselves, from `CONFIG_SPIRAM_SIZE` / `CONFIG_ESPTOOLPY_FLASHSIZE_*`. You
can still set each setting with a `-D` flag, and that always wins over the profile.

## Measured behavior (ESP32, esp32dev, COM3)

**The event latency does not depend on the interval of the idle sweep.** With the WiFi power save off,
to isolate the scheduler, `GET /health` over 15 requests:

| `PROTOCORE_WORKER_POLL_TICKS` | avg     | min     | max     |
| ----------------------------- | ------- | ------- | ------- |
| 1                             | 27.2 ms | 12.4 ms | 35.1 ms |
| 100                           | 28.0 ms | 12.5 ms | 42.2 ms |

The result is the same with an idle sweep 100x longer. A poll with no task notification would wait up to
one full sweep for each request (an average of ~50 ms at `POLL_TICKS=100`).

**The idle worker wakes `tick_rate / PROTOCORE_WORKER_POLL_TICKS` times each second.** At the 1 kHz tick of
Arduino, that is `1000 / POLL_TICKS` wakes each second with no traffic. That is 1000/s at the default of
1, and 10/s at 100. Each wake is one context switch, and one service pass over the idle connections.

A higher value of this setting cuts that idle CPU of the service loop by the same ratio, with no cost in
latency. On a real build, the routine tasks of WiFi and IDF use most of the idle CPU. Thus the main gain of a
high value is fewer wakes (more CPU and power margin), and not a change to the request latency.

**Parallel throughput (a current benchmark).** A handler that uses the CPU for ~0.2 s, with 4 requests at
the same time: `PROTOCORE_WORKER_COUNT=1` gives ~5.9 requests each second, and `=2` gives ~9.1 (~1.5x). It is not a
full 2x, because worker 1 shares Core 0 with WiFi and the stack task. The latency of a single request does not change.

## Recipes

- **Default / low latency (most builds).** Leave everything at the default. One worker on Core 1,
  `loop()` free, and the code services each event at once.
- **Battery / mostly idle.** Make `PROTOCORE_WORKER_POLL_TICKS` higher (for example 100, for an idle sweep
  of ~10 Hz). There are far fewer idle wakes. Events still wake the worker at once, and thus there is no
  cost in latency. Keep it well below your connection time limit, and thus the code still removes old
  connections quickly.
- **A handler that uses much CPU / throughput.** Set `PROTOCORE_WORKER_COUNT=2` to run each handler on
  Core 0 and on Core 1. Expect ~1.5x, and not 2x, because Core 0 also runs WiFi and the stack task. Make sure that
  `MAX_CONNS >= PROTOCORE_WORKER_COUNT`, and that each handler touches only the state of its own
  connection. The model already guarantees the isolation of the connections.
- **Bursts of connections.** Make `EVT_QUEUE_DEPTH` higher, and thus a burst of accept and data events
  cannot overflow a queue. The code drops an overflow, and does not block, to keep the stack task free.
  Make `MAX_CONNS` higher for more connections at the same time. The BSS cost is a fixed, linear value.
- **Move away from a busy core.** Set `PROTOCORE_WORKER_CORE=0` only if your application holds Core 1
  busy. By default, Core 1 is the correct place, because Core 0 carries WiFi and the stack task.

## Determinism notes

- Each setting above changes a fixed size of BSS, or the schedule. No setting adds a heap allocation or a
  loop with no bound.
- `PROTOCORE_WORKER_COUNT > 1` adds `PROTOCORE_PLAINTEXT_SCRATCH` of BSS for each extra worker, and one
  event queue for each worker. All of it is static.
- The internal time base stays at 1000 Hz for each value of `PROTOCORE_WORKER_POLL_TICKS` (see
  `src/server/clock/clock.h`). Thus each time limit holds its tested resolution of 1 ms.
