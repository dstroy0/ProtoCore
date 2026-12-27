// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Shared CCOUNT microbench macros for performance_benching/<layer>/<feature>/main/main.c.
// Built on Clock.cycles / protocore_cycles_to_ns (server/clock/clock.h), the library's wrapper around
// the cycle counter the platform supplies. Every bench includes this and prints one "DB " line per
// benched operation; each bench loops its timing block.
//
// Two arms. On silicon the counter is CCOUNT (JTAG-observable), the bench runs on its own FreeRTOS
// task and never returns, and the lines go out over USB-Serial/JTAG. On host the counter is the
// stand-in in test/core_setup/hal/host, and the bench is a plain main(). It runs one pass and exits. Thus a
// runner can collect it.

#ifndef PROTOCORE_PERF_DEVICE_BENCH_H
#define PROTOCORE_PERF_DEVICE_BENCH_H

#include "server/clock/clock.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#if PROTOCORE_VENDOR_SILICON
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#endif

/// The clock that the cycle counts measure against, in MHz.
///
/// On silicon that is the rig's pinned CPU clock, a compile-time fact. On host there is no pinned
/// clock and nothing throttles the CPU to one. Thus it is the host's own measured rate and the bench
/// runs all the way: counts are real host cycles and the times derived from them are real. Pinning
/// it there instead reported a host figure as though the part ran at some other clock.
/// Override with -DDBENCH_CPU_MHZ=<n> to report against a fixed rate on either arm.
#ifndef DBENCH_CPU_MHZ
#if PROTOCORE_VENDOR_SILICON
#define DBENCH_CPU_MHZ 240u
#else
#define DBENCH_CPU_MHZ protocore_platform_cycle_mhz()
#endif
#endif

/// One cycle-counter read. Clock.cycles writes the count to Clock.cyc.
#define DBENCH_CYCLE_READ(dst)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        Clock.cycles(Clock.internal);                                                                                  \
        (dst) = Clock.cyc;                                                                                             \
    } while (0)

/// The gap between reported lines: one RTOS tick on silicon, nothing on host.
#if PROTOCORE_VENDOR_SILICON
#define DBENCH_SETTLE() vTaskDelay(1)
#else
#define DBENCH_SETTLE() ((void)0)
#endif

/// Warm once, run N iterations, leave the mean cycle count in `out_cy` (a double lvalue).
/// The measurement; every reporting macro is a printf around it.
#define DBENCH_CYCLES(N, expr, out_cy)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        expr; /* warm */                                                                                               \
        embed_u32 _c0, _c1;                                                                                            \
        DBENCH_CYCLE_READ(_c0);                                                                                        \
        for (embed_u32 _i = 0; _i < (embed_u32)(N); _i++)                                                              \
        {                                                                                                              \
            expr;                                                                                                      \
        }                                                                                                              \
        DBENCH_CYCLE_READ(_c1);                                                                                        \
        (out_cy) = (double)(_c1 - _c0) / (double)(N);                                                                  \
    } while (0)

// One text and one number of a report line: the text, then the number in a cell of @p width octets with its
// spaces on the right. A width of 0 is no cell.
static inline embed_word dbench_cell(char *out, embed_word cap, embed_word at, const char *text, double value,
                                     embed_u8 decimals, embed_word width)
{
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = text);
    const embed_word start = at;
    at = EMBED_CALL(verba_fractio.fixed, VerbaFractioCfg, .out = out, .cap = cap, .at = at, .real = value,
                    .decimals = decimals);
    return protocore_console_pad(out, cap, start, at, width);
}

// The head of a report line: "DB ", then the label in a cell of 30 octets.
static inline embed_word dbench_head(char *out, embed_word cap, const char *label)
{
    embed_word at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .text = "DB ");
    const embed_word start = at;
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = label);
    return protocore_console_pad(out, cap, start, at, 30u);
}

// The report line of one op: the cycles, the microseconds and the nanoseconds of the mean.
static inline void dbench_report_op(const char *label, double cy)
{
    char line[PROTOCORE_CONSOLE_LINE_MAX];
    embed_word at = dbench_head(line, EMBED_SIZEOF(line), label);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " cyc=", cy, 0u, 11u);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " us=", cy / (double)DBENCH_CPU_MHZ, 2u, 9u);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " ns=", (cy * 1000.0) / (double)DBENCH_CPU_MHZ, 0u, 0u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = "\n");
    protocore_console_write(PROTOCORE_CONSOLE_OUT, line, at);
}

// The report line of one bulk op: the cycles, the nanoseconds of each octet, the rate, and the octets.
static inline void dbench_report_bulk(const char *label, double cy, double nspb, double mbs, unsigned bytes)
{
    char line[PROTOCORE_CONSOLE_LINE_MAX];
    embed_word at = dbench_head(line, EMBED_SIZEOF(line), label);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " cyc=", cy, 0u, 11u);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " ns/B=", nspb, 2u, 8u);
    at = dbench_cell(line, EMBED_SIZEOF(line), at, " MB/s=", mbs, 1u, 8u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = " (");
    at = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .val = bytes);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = "B)\n");
    protocore_console_write(PROTOCORE_CONSOLE_OUT, line, at);
}

/// One-shot op (build/encode/decode/parse call that isn't a bulk byte stream). Warms once, runs
/// N iterations, reports the mean in cycles / us / ns.
#define DBENCH_OP(label, N, expr)                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        double _cy = 0.0;                                                                                              \
        DBENCH_CYCLES(N, expr, _cy);                                                                                   \
        dbench_report_op(label, _cy);                                                                                  \
        DBENCH_SETTLE();                                                                                               \
    } while (0)

/// Bulk op over `bytes` (encode/decode/checksum/pack of a byte buffer). Reports cyc/op, ns/byte, MB/s.
#define DBENCH_BULK(label, N, bytes, expr)                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        double _cy = 0.0;                                                                                              \
        DBENCH_CYCLES(N, expr, _cy);                                                                                   \
        double _nspb = ((_cy * 1000.0) / (double)DBENCH_CPU_MHZ) / (double)(bytes);                                    \
        double _mbs = (_nspb > 0.0) ? (1000.0 / _nspb) : 0.0;                                                          \
        dbench_report_bulk(label, _cy, _nspb, _mbs, (unsigned)(bytes));                                                \
        DBENCH_SETTLE();                                                                                               \
    } while (0)

/// The bench: prepare the fixtures, then loop the timed ops. Fixtures stay local to it. Thus a
/// runtime initializer is as legal here as it was in the sketch.
void dbench_run(void);

/// What the counter is on this arm, for the banner: the part's cycle counter, or the host's.
#if PROTOCORE_VENDOR_SILICON
#define DBENCH_COUNTER "CCOUNT"
#else
#define DBENCH_COUNTER "host cycles"
#endif

/// Start-of-cycle line. It names the feature and the clock that the cycle counts measure against.
#define DBENCH_BANNER(label)                                                                                           \
    protocore_console_put(                                                                                             \
        PROTOCORE_CONSOLE_OUT,                                                                                         \
        (const mmgr_field[]){                                                                                          \
            {MMGR_FK_LIT, 0u,                                                                                          \
             (embed_u16)(EMBED_SIZEOF("DB ==== " label " microbench start (" DBENCH_COUNTER " @ ") - 1u),              \
             "DB ==== " label " microbench start (" DBENCH_COUNTER " @ "},                                             \
            MMGR_U32,                                                                                                  \
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" MHz) ====\n") - 1u), " MHz) ====\n"},                         \
            MMGR_END},                                                                                                 \
        (const mmgr_fval[]){MMGR_VU32((embed_u32)DBENCH_CPU_MHZ)}, 1u)

/// End-of-cycle marker. On silicon it pauses and the caller's loop starts the next pass. On host it
/// ends the process. Thus a runner gets only the one pass that it asked for.
#if PROTOCORE_VENDOR_SILICON
#define DBENCH_DONE()                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        protocore_console_put(                                                                                         \
            PROTOCORE_CONSOLE_OUT,                                                                                     \
            (const mmgr_field[]){                                                                                      \
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("DB ==== DONE ====\n") - 1u), "DB ==== DONE ====\n"},       \
                MMGR_END},                                                                                             \
            EMBED_NULL, 0u);                                                                                           \
        vTaskDelay(5000 / portTICK_PERIOD_MS);                                                                         \
    } while (0)
#else
#define DBENCH_DONE()                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        protocore_console_put(                                                                                         \
            PROTOCORE_CONSOLE_OUT,                                                                                     \
            (const mmgr_field[]){                                                                                      \
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("DB ==== DONE ====\n") - 1u), "DB ==== DONE ====\n"},       \
                MMGR_END},                                                                                             \
            EMBED_NULL, 0u);                                                                                           \
        protocore_platform_exit(0);                                                                                    \
    } while (0)
#endif

/// One literal text to the console. The text is a string literal. Thus the compiler knows its length.
#define DBENCH_SAY(text_) protocore_console_write(PROTOCORE_CONSOLE_OUT, (text_), EMBED_SIZEOF(text_) - 1u)

/// The entry every bench shares: a boot line, then dbench_run() - pinned to core 1 at priority 24
/// on silicon, called directly on host.
#if PROTOCORE_VENDOR_SILICON
#define DBENCH_MAIN(label)                                                                                             \
    static void dbench_task(void *arg)                                                                                 \
    {                                                                                                                  \
        (void)arg;                                                                                                     \
        dbench_run();                                                                                                  \
    }                                                                                                                  \
    void app_main(void);                                                                                               \
    void app_main(void)                                                                                                \
    {                                                                                                                  \
        vTaskDelay(2500 / portTICK_PERIOD_MS);                                                                         \
        DBENCH_SAY("\nDB boot: " label " device microbench\n");                                                        \
        xTaskCreatePinnedToCore(dbench_task, "dbench", 16384, EMBED_NULL, 24, EMBED_NULL, 1);                          \
    }
#else
#define DBENCH_MAIN(label)                                                                                             \
    int main(void)                                                                                                     \
    {                                                                                                                  \
        DBENCH_SAY("\nDB boot: " label " host microbench\n");                                                          \
        dbench_run();                                                                                                  \
        return 0;                                                                                                      \
    }
#endif

#endif // PROTOCORE_PERF_DEVICE_BENCH_H
