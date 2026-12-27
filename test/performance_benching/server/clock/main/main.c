// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the pluggable monotonic clock (services/clock,
// src/server/clock/clock.h): Clock.millis on the platform default vs. a custom-clock override divided
// down to the internal 1000 Hz, the latency-budget bookkeeping (protocore_lat_begin/protocore_lat_end) that
// services like dma/hw_health drive per-transaction, and the protocore_cycles_to_ns() conversion used to
// report every "DB ..." line in this very harness. All four are pure CPU-side math/bookkeeping.
// Out of scope: the platform millis()/
// micros()/ESP.getCycleCount() calls themselves are on-chip counter reads (no I2C/SPI/UART/radio/
// socket). Thus they are timed as-is and not stubbed - there is no external peripheral to remove.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/clock -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/clock/clock.h"

// Free-running fake tick sources for the custom-clock benches below: deterministic, no hardware,
// just enough state change per call to keep the compiler from folding the call away.
static embed_u32 g_fake_ticks = 0;
static embed_u32 fake_tick_fn(void)
{
    return g_fake_ticks += 8; // 8 kHz-ish free-running source
}
static embed_u32 g_fake_us = 0;
static embed_u32 fake_us_fn(void)
{
    return g_fake_us += 10; // 1 MHz source, 10 us per call
}

/** @brief Install @p fn as the millisecond source, counting at @p rate; EMBED_NULL reverts to the platform's. */
static void set_ms_clock(protocore_clock_fn fn, embed_u32 rate)
{
    Clock.src.fn = fn;
    Clock.src.ticks_per_second = rate;
    Clock.set_ms(Clock.internal);
}

/** @brief Install @p fn as the microsecond source, counting at @p rate; EMBED_NULL reverts. */
static void set_us_clock(protocore_clock_fn fn, embed_u32 rate)
{
    Clock.src.fn = fn;
    Clock.src.ticks_per_second = rate;
    Clock.set_us(Clock.internal);
}

/** @brief Milliseconds since boot. */
static embed_u32 millis_now(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

void dbench_run(void)
{
    static protocore_latency_stat lat;
    protocore_lat_reset(&lat);

    for (;;)
    {
        DBENCH_BANNER("clock");
        volatile embed_u32 sink = 0;

        set_ms_clock(EMBED_NULL, 0); // platform default (millis())
        DBENCH_OP("Clock.millis (platform default)", 200000, sink += millis_now());

        set_ms_clock(fake_tick_fn, 8000); // 8 kHz source -> divided down to 1000 Hz internally
        DBENCH_OP("Clock.millis (custom clock /8kHz)", 200000, sink += millis_now());
        set_ms_clock(EMBED_NULL, 0); // revert

        set_us_clock(fake_us_fn, 1000000); // 1 MHz source -> 1:1 microseconds
        DBENCH_OP("protocore_lat_begin+protocore_lat_end", 100000, {
            embed_u32 _t = protocore_lat_begin();
            protocore_lat_end(&lat, _t, 50);
        });
        set_us_clock(EMBED_NULL, 0); // revert

        DBENCH_OP("protocore_cycles_to_ns", 200000, sink += protocore_cycles_to_ns(54321u, 240));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("clock")
