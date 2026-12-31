// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file clock.h
 * @brief Pluggable monotonic clock for all library timing.
 *
 * The library's internal timing runs at **1000 Hz** - one tick is one millisecond,
 * the cadence the test suite asserts and every timeout / poll is expressed in.
 * `Clock.millis()` is that single time source, leaving the reading in `Clock.ms`; by
 * default it is the platform `millis()`.
 *
 * To drive the library from your own clock (a hardware timer, an external RTC, a
 * simulation clock), call:
 *
 *     Clock.src.fn = my_clock_fn;
 *     Clock.src.ticks_per_second = my_ticks_per_second;
 *     Clock.set_ms(Clock.internal);
 *
 * Your clock reports a free-running tick count at `ticks_per_second`. The library
 * **divides it down to its internal 1000 Hz**. Thus timeouts and polling keep the
 * exact 1 ms granularity the tests verify regardless of how fast your clock runs.
 * Pass a rate >= 1000, ideally a multiple of 1000 for exact division (e.g. a
 * 1 MHz timer -> ticks_per_second = 1000000, divided by 1000). Pass `EMBED_NULL` to
 * revert to the platform default. One source covers everything - swap it once and
 * every subsystem follows.
 *
 * The worker poll cadence is fixed at 1000 Hz (the tested default); a build can
 * trade latency for idle power with PROTOCORE_WORKER_POLL_TICKS - see protocore_config.h.
 *
 * The installed clocks live in clock.c, one instance for the whole program. Thus a
 * build that reads the clock links that translation unit.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CLOCK_H
#define PROTOCORE_CLOCK_H

#include "protocore_config.h" // the entry point: EMBED_INLINE, embed_types.h, and the platform time base

EMBED_BEGIN_DECLS

/** @brief User clock: returns a free-running monotonic tick count. */
typedef embed_u32 (*protocore_clock_fn)(void);

/**
 * @brief Install a custom clock running at @p ticks_per_second; the library divides
 *        it down to its internal 1000 Hz. Pass (EMBED_NULL, 0) to revert to the
 *        platform default.
 */
/** @brief A time source and the rate it counts at. */
typedef struct
{
    protocore_clock_fn fn;      ///< the source; EMBED_NULL falls back to the platform's own
    embed_u32 ticks_per_second; ///< its rate, divided down to the library's
} ClockSrcArgs;

/** @brief The installed clocks and the calls that read them, described only in clock.c. */
struct ClockInternal;

/**
 * @brief The pluggable time source.
 *
 * A caller sets the members a call takes, invokes it through ::Clock, and reads the outcome off the
 * same handle. The installed sources are internal.
 *
 * @var ServerClockNs::src
 *                               a time source and the rate it counts at
 * @var ServerClockNs::ms
 *                               milliseconds since boot
 * @var ServerClockNs::us
 *                               microseconds since boot
 * @var ServerClockNs::cyc
 *                               the count of CPU cycles, which never stops
 * @var ServerClockNs::set_ms
 *                               install the millisecond source
 * @var ServerClockNs::millis
 *                               read it, or the clock of the platform where the caller gave no source
 * @var ServerClockNs::set_us
 *                               install the microsecond source
 * @var ServerClockNs::micros
 *                               read it, or the clock of the platform where the caller gave no source
 * @var ServerClockNs::cycles
 *                               read the cycle counter
 * @var ServerClockNs::internal
 *                               the installed sources and the calls that read them
 *
 * The sources live behind the handle and not in this header because a caller installing a clock
 * and the library reading it are different translation units and have to see the same value.
 */
typedef struct
{
    ClockSrcArgs src;

    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
    embed_u32 us;
    embed_u32 cyc;

    void (*set_ms)(struct ClockInternal *ctx);
    void (*millis)(struct ClockInternal *ctx);
    void (*set_us)(struct ClockInternal *ctx);
    void (*micros)(struct ClockInternal *ctx);
    void (*cycles)(struct ClockInternal *ctx);

    struct ClockInternal *internal;
} ServerClockNs;

/** @brief The one symbol this module exports. */
extern ServerClockNs Clock;

/** @brief The library's monotonic time at 1000 Hz (milliseconds). */

/**
 * @brief Block for @p ms milliseconds - the library's single delay primitive.
 *
 * Hands the core back for @p ms ticks. A tick is a millisecond, and zero is a bare yield.
 */
EMBED_INLINE void pcdelay(embed_u32 wait_ms)
{
    protocore_platform_task_delay(wait_ms);
}

// ---------------------------------------------------------------------------
// Microsecond time base (v5 clock-awareness): ISR timestamps + sub-ms latency
// ---------------------------------------------------------------------------
//
// A second, higher-resolution source for real-time work: timestamping a hardware
// event in an ISR and budgeting how long a piece of work takes. Pluggable like the
// millisecond clock; the default is the platform micros() on device, or
// protocore_millis() * 1000 on host (override for sub-ms precision in tests).

/**
 * @brief Install a custom microsecond clock running at @p ticks_per_second; the
 *        library divides it down to 1 MHz. Pass (EMBED_NULL, 0) for the platform
 *        default.
 */

/**
 * @brief Monotonic microseconds - the high-resolution time base for ISR
 *        timestamps and sub-millisecond latency. Safe to call from an ISR. Wraps
 *        roughly every 71 minutes. Thus use it only for short deltas (unsigned
 *        subtraction is wrap-safe).
 */

/**
 * @brief Block for at least @p us microseconds of REAL time - a hardware settle.
 *
 * ::pcdelay sleeps the task one RTOS tick at a time and a tick is a millisecond. Thus it cannot
 * express a shorter wait: asking it for 500 us waits 1 ms.
 *
 * This reads ::protocore_platform_micros, the raw counter, and NOT ::protocore_micros. The library clock is
 * pluggable: an application can install one that runs at its own rate, and a test can install one
 * it steps by hand. A part that needs 500 us to settle needs 500 us of real time. Thus a clock the
 * application controls cannot be what decides when the wait ends - against a stepped clock this
 * returns at once or never returns. The subtraction is unsigned. Thus the counter's wrap is safe.
 *
 * This SPINS: it does not yield, and nothing else on the core runs while it does. That holds only
 * where the wait is part of bringing a device up. On the request path it stalls handle() for its
 * whole duration, which the pump's latency budget then records.
 */
EMBED_INLINE void protocore_delay_us(embed_u32 us)
{
    embed_u32 start = protocore_platform_micros();
    while (protocore_platform_micros() - start < us)
    {
        // The wait does no work. The loop only reads the clock until the delay ends.
    }
}

// ---------------------------------------------------------------------------
// Latency budgeting: measure an operation against a microsecond budget
// ---------------------------------------------------------------------------

/**
 * @brief Rolling latency statistics in microseconds: sample count, min / max /
 *        mean, and how many samples blew a budget. Fixed size, no heap; a
 *        subsystem (the preempting queue, a DMA path, a forwarding rule) keeps one
 *        and reports it for real-time visibility.
 */
typedef struct
{
    embed_u32 count;
    embed_u32 over_budget; ///< samples whose latency exceeded the budget
    embed_u32 min_us;
    embed_u32 max_us;
    embed_u64 sum_us;
} protocore_latency_stat;

/** @brief Zero a stat (min seeded high so the first sample sets it). */
EMBED_INLINE void protocore_lat_reset(protocore_latency_stat *s)
{
    s->count = 0;
    s->over_budget = 0;
    s->min_us = 0xFFFFFFFFu;
    s->max_us = 0;
    s->sum_us = 0;
}

/** @brief Start of a measured span: capture the current microsecond time. */
EMBED_INLINE embed_u32 protocore_lat_begin(void)
{
    Clock.micros(Clock.internal);
    return Clock.us;
}

/**
 * @brief End of a span started at @p start_us: record its latency, counting it as
 *        over-budget when @p budget_us is non-zero and exceeded. Wrap-safe.
 */
EMBED_INLINE void protocore_lat_end(protocore_latency_stat *s, embed_u32 start_us, embed_u32 budget_us)
{
    Clock.micros(Clock.internal);
    embed_u32 lat = Clock.us - start_us; // wrap-safe unsigned delta
    s->count++;
    s->sum_us += lat;
    if (lat < s->min_us)
    {
        s->min_us = lat;
    }
    if (lat > s->max_us)
    {
        s->max_us = lat;
    }
    if (budget_us && lat > budget_us)
    {
        s->over_budget++;
    }
}

/** @brief Mean latency (us) over the recorded samples, 0 if none. */
EMBED_INLINE embed_u32 protocore_lat_avg_us(const protocore_latency_stat *s)
{
    return s->count ? (embed_u32)(s->sum_us / s->count) : 0u;
}

// ---------------------------------------------------------------------------
// CPU cycle counter (v5 clock-awareness): sub-microsecond jitter measurement
// ---------------------------------------------------------------------------
//
// protocore_micros() wraps the platform micros(), which is itself commonly derived from
// a 1 MHz-divided cycle counter - roughly 1 us of quantization noise. That is too
// coarse to characterize a single SPI-DMA transaction: at a 20 MHz SPI clock one
// byte is 400 ns, and a fast external DAQ/scope can complete several DMA transfers
// within one microsecond tick. protocore_cycles() reads the CPU cycle counter directly
// for nanosecond-grade deltas - trigger-to-first-sample latency, inter-transfer jitter -
// the same primitive mmgr/dma and the pentesting rig's cryptobench already reach for ad
// hoc; this gives every subsystem one named, documented entry point instead. Like
// protocore_micros, it wraps (roughly every 18 s at 240 MHz) - use it only for short
// deltas via wrap-safe unsigned subtraction.

/**
 * @brief Free-running CPU cycle count. ISR-safe. On a part that has one this is the
 *        hardware cycle counter; on host it falls back to protocore_micros()
 *        scaled by @p host_fallback_mhz (a coarse stand-in - override with a real
 *        cycle source in a host test that needs nanosecond precision).
 */

/**
 * @brief Convert a cycle-count delta to nanoseconds at @p cpu_mhz (the running CPU
 *        frequency, as the platform reports it). @p delta_cycles must come
 *        from a wrap-safe unsigned subtraction of two protocore_cycles() reads.
 */
EMBED_INLINE embed_u32 protocore_cycles_to_ns(embed_u32 delta_cycles, embed_u32 cpu_mhz)
{
    return cpu_mhz ? (embed_u32)(((embed_u64)delta_cycles * 1000u) / cpu_mhz) : 0u;
}

EMBED_END_DECLS

#endif // PROTOCORE_CLOCK_H
