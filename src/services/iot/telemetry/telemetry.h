// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file telemetry.h
 * @brief Zero-heap sample aggregation (PROTOCORE_ENABLE_TELEMETRY): a moving window, a rate, a totalizer.
 *
 * No external specification governs this module. The three accumulators are ordinary descriptive
 * statistics and numeric integration over caller-owned records, and every name here is this
 * library's own.
 *
 *   - ::TelemetryWindow     the arithmetic mean, the population variance, the standard deviation,
 *                           the minimum and the maximum of the last @c cap samples. The mean and
 *                           the variance come off running sums. Thus a push and either read are each
 *                           a fixed number of operations. The minimum and the maximum scan the
 *                           samples held.
 *   - ::TelemetryRate       the first difference between successive samples, in units per second.
 *   - ::TelemetryTotalizer  the trapezoidal integral of a rate over time. Its value is the quantity
 *                           SenML names Sum (RFC 8428 sec 4.2, label "s" in sec 4.3 Table 1): the
 *                           integrated sum of the values over time, in the Unit multiplied by
 *                           seconds.
 *
 * The caller owns every byte: the window's sample array is a float array it passes in, and the
 * three accumulator records are its own. Nothing here allocates, and the module keeps no file-scope
 * state.
 *
 * Elapsed time is the unsigned difference of a monotonic millisecond count. Thus a counter rollover
 * subtracts correctly.
 *
 * The module exports one symbol, @ref Telemetry. Everything in telemetry.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TELEMETRY_H
#define PROTOCORE_TELEMETRY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_TELEMETRY

EMBED_BEGIN_DECLS

/**
 * @brief A moving window over the last @c cap samples, in storage the caller provides.
 *
 * The running sums carry the mean and the variance; the sample array carries the minimum and the
 * maximum. The write cursor wraps at @c cap. Thus the array holds the newest @c count samples.
 */
typedef struct
{
    float *buf;      ///< the sample storage the caller bound, cap floats or more
    embed_u16 cap;   ///< how many samples the window holds
    embed_u16 count; ///< how many it holds now, at most cap
    embed_u16 head;  ///< the next write index, and the oldest sample once full
    double sum;      ///< the running sum of the samples held
    double sum_sq;   ///< the running sum of their squares
} TelemetryWindow;

/** @brief The first difference between successive samples, in units per second. */
typedef struct
{
    float last_value;  ///< the previous sample
    embed_u32 last_ms; ///< the monotonic millisecond count it arrived at
    embed_bool primed; ///< a first sample has been seen
} TelemetryRate;

/** @brief The trapezoidal integral of a rate over time: SenML's Sum (RFC 8428 sec 4.2). */
typedef struct
{
    double total;      ///< the accumulated total, in rate units multiplied by seconds
    float last_rate;   ///< the previous rate sample
    embed_u32 last_ms; ///< the monotonic millisecond count it arrived at
    embed_bool primed; ///< a first rate sample has been seen
} TelemetryTotalizer;

/** @brief The window a call acts on, the storage an init binds to it, and the sample a push adds. */
typedef struct
{
    TelemetryWindow *w; ///< the accumulator every window call names
    float *buf;         ///< the sample storage an init binds
    embed_u16 cap;      ///< how many samples that storage holds
    float sample;       ///< the sample a push adds
} TelemetryWindowArgs;

/** @brief The rate tracker a call acts on, and the timed sample an update differentiates. */
typedef struct
{
    TelemetryRate *r; ///< the accumulator every rate call names
    float value;      ///< the sample an update differentiates
    embed_u32 now_ms; ///< the monotonic millisecond count it arrived at
} TelemetryRateArgs;

/** @brief The totalizer a call acts on, and the timed rate an add integrates. */
typedef struct
{
    TelemetryTotalizer *t; ///< the accumulator every totalizer call names
    float rate;            ///< the rate an add integrates, in units per second
    embed_u32 now_ms;      ///< the monotonic millisecond count it arrived at
} TelemetryTotalizerArgs;

/**
 * @brief The sample aggregators: a moving window, a rate of change, and a totalizer.
 *
 * A caller sets the members a call takes, invokes it through ::Telemetry, and reads the outcome off
 * the same handle.
 *
 * No slot member: each call names its own caller-owned accumulator through the sub-struct of its
 * concern. Thus no call names a row.
 *
 * @var TelemetryVars::window
 *                                       the window a call acts on, and what an init or a push feeds it
 * @var TelemetryVars::rate
 *                                       the rate tracker a call acts on, and what an update feeds it
 * @var TelemetryVars::totalizer
 *                                       the totalizer a call acts on, and what an add feeds it
 * @var TelemetryVars::ok
 *                                       true when the call reached a bound accumulator; a window
 *                                     statistic also needs one sample held
 * @var TelemetryVars::u16
 *                                       a call's unsigned count outcome
 * @var TelemetryVars::f32
 *                                       a call's single-precision outcome
 * @var TelemetryVars::f64
 *                                       a call's double-precision outcome
 * @var TelemetryNs::window_init
 *                                     bind @c window.buf and @c window.cap to @c window.w and empty it
 * @var TelemetryNs::window_push
 *                                     add @c window.sample, evicting the oldest sample once full
 * @var TelemetryNs::window_count
 *                                     the samples held, into @c u16
 * @var TelemetryNs::window_mean
 *                                     their arithmetic mean, into @c f32
 * @var TelemetryNs::window_variance
 *                                     their population variance, into @c f32
 * @var TelemetryNs::window_stddev
 *                                     the square root of that variance, into @c f32
 * @var TelemetryNs::window_min
 *                                     the smallest sample held, into @c f32
 * @var TelemetryNs::window_max
 *                                     the largest sample held, into @c f32
 * @var TelemetryNs::rate_init
 *                                     drop the prior sample. Thus the next update primes @c rate.r
 * @var TelemetryNs::rate_update
 *                                     feed @c rate.value at @c rate.now_ms and report the change per
 *                                     second since the previous sample, into @c f32
 * @var TelemetryNs::totalizer_init
 *                                     zero @c totalizer.t and drop its prior rate sample
 * @var TelemetryNs::totalizer_add
 *                                     integrate @c totalizer.rate from the previous sample to
 *                                     @c totalizer.now_ms by the trapezoidal rule, into @c f64
 * @var TelemetryNs::totalizer_total
 *                                     the running total, into @c f64 (SenML Sum, RFC 8428 sec 4.2)
 * @var TelemetryNs::totalizer_reset
 *                                     zero the running total and drop the prior rate sample
 */
typedef struct
{
    TelemetryWindowArgs window;       ///< what a window call acts on and reads
    TelemetryRateArgs rate;           ///< what a rate call acts on and reads
    TelemetryTotalizerArgs totalizer; ///< what a totalizer call acts on and reads
    embed_bool ok;
    embed_u16 u16;
    float f32;
    double f64;
} TelemetryVars;

/** @brief The operands and the outcome. */
extern TelemetryVars TelemetryV;

/** @brief The entries. */
typedef struct
{
    void (*const window_init)(const embed_u8 *work);
    void (*const window_push)(const embed_u8 *work);
    void (*const window_count)(const embed_u8 *work);
    void (*const window_mean)(const embed_u8 *work);
    void (*const window_variance)(const embed_u8 *work);
    void (*const window_stddev)(const embed_u8 *work);
    void (*const window_min)(const embed_u8 *work);
    void (*const window_max)(const embed_u8 *work);
    void (*const rate_init)(const embed_u8 *work);
    void (*const rate_update)(const embed_u8 *work);
    void (*const totalizer_init)(const embed_u8 *work);
    void (*const totalizer_add)(const embed_u8 *work);
    void (*const totalizer_total)(const embed_u8 *work);
    void (*const totalizer_reset)(const embed_u8 *work);
} TelemetryNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TelemetryV, or a region of the borrow at a fixed offset.
void protocore_telemetry_window_init(const embed_u8 *work);
void protocore_telemetry_window_push(const embed_u8 *work);
void protocore_telemetry_window_count(const embed_u8 *work);
void protocore_telemetry_window_mean(const embed_u8 *work);
void protocore_telemetry_window_variance(const embed_u8 *work);
void protocore_telemetry_window_stddev(const embed_u8 *work);
void protocore_telemetry_window_min(const embed_u8 *work);
void protocore_telemetry_window_max(const embed_u8 *work);
void protocore_telemetry_rate_init(const embed_u8 *work);
void protocore_telemetry_rate_update(const embed_u8 *work);
void protocore_telemetry_totalizer_init(const embed_u8 *work);
void protocore_telemetry_totalizer_add(const embed_u8 *work);
void protocore_telemetry_totalizer_total(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Telemetry.window_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TelemetryNs Telemetry __attribute__((unused)) = {
    .window_init = protocore_telemetry_window_init,
    .window_push = protocore_telemetry_window_push,
    .window_count = protocore_telemetry_window_count,
    .window_mean = protocore_telemetry_window_mean,
    .window_variance = protocore_telemetry_window_variance,
    .window_stddev = protocore_telemetry_window_stddev,
    .window_min = protocore_telemetry_window_min,
    .window_max = protocore_telemetry_window_max,
    .rate_init = protocore_telemetry_rate_init,
    .rate_update = protocore_telemetry_rate_update,
    .totalizer_init = protocore_telemetry_totalizer_init,
    .totalizer_add = protocore_telemetry_totalizer_add,
    .totalizer_total = protocore_telemetry_totalizer_total,
    .totalizer_reset = protocore_telemetry_totalizer_init,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TELEMETRY

#endif // PROTOCORE_TELEMETRY_H
