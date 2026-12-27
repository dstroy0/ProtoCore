// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the sample aggregators (services/iot/telemetry/telemetry.h).
//
// No specification governs this module: telemetry.h says so, and only the totalizer's meaning is
// borrowed, from SenML's Sum (RFC 8428 sec 4.2, "the integrated sum of the values over time").
// Every expected value below is therefore PROPERTIES plus arithmetic derived here from the
// definitions of mean, population variance, first difference and the trapezoidal rule, with the
// derivation written above the case. The load-bearing case is test_window_mean_variance_stddev:
// its eight samples make the mean, the variance and the standard deviation come out whole. Thus a
// sample-variance denominator or a dropped term changes the digits and not the last bit.

#include "services/iot/telemetry/telemetry.h"

#include <unity.h>

static embed_u8 telemetry_work[16]; // the borrow an entry takes; Telemetry never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static TelemetryWindow g_w;
static float g_buf[8];
static TelemetryRate g_r;
static TelemetryTotalizer g_t;

static void window_init(embed_u16 cap)
{
    TelemetryV.window.w = &g_w;
    TelemetryV.window.buf = g_buf;
    TelemetryV.window.cap = cap;
    Telemetry.window_init(telemetry_work);
}

static void push(float sample)
{
    TelemetryV.window.w = &g_w;
    TelemetryV.window.sample = sample;
    Telemetry.window_push(telemetry_work);
}

static float rate(float value, embed_u32 now_ms)
{
    TelemetryV.rate.r = &g_r;
    TelemetryV.rate.value = value;
    TelemetryV.rate.now_ms = now_ms;
    Telemetry.rate_update(telemetry_work);
    return TelemetryV.f32;
}

static double integrate(float r, embed_u32 now_ms)
{
    TelemetryV.totalizer.t = &g_t;
    TelemetryV.totalizer.rate = r;
    TelemetryV.totalizer.now_ms = now_ms;
    Telemetry.totalizer_add(telemetry_work);
    return TelemetryV.f64;
}

// The samples 2 4 4 4 5 5 7 9.
//   sum      = 2+4+4+4+5+5+7+9                     = 40
//   mean     = 40 / 8                              =  5
//   sum_sq   = 4+16+16+16+25+25+49+81              = 232
//   variance = sum_sq/n - mean^2 = 232/8 - 25 = 29 - 25 = 4   (population, divisor n)
//   stddev   = sqrt(4)                             =  2
// A sample variance, divisor n-1, would be 32/7 = 4.571..., which these assertions reject.
void test_window_mean_variance_stddev(void)
{
    static const float S[8] = {2.0f, 4.0f, 4.0f, 4.0f, 5.0f, 5.0f, 7.0f, 9.0f};
    window_init(8);
    for (int i = 0; i < 8; i++)
    {
        push(S[i]);
    }

    TelemetryV.window.w = &g_w;
    Telemetry.window_count(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_UINT16(8u, TelemetryV.u16);

    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_FLOAT(5.0f, TelemetryV.f32);

    Telemetry.window_variance(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(4.0f, TelemetryV.f32);

    Telemetry.window_stddev(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(2.0f, TelemetryV.f32);

    Telemetry.window_min(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(2.0f, TelemetryV.f32);

    Telemetry.window_max(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(9.0f, TelemetryV.f32);
}

// A window of capacity 4 fed five samples holds the last four, 2 3 4 5:
//
// ```
//   count stays 4, mean = (2+3+4+5)/4 = 14/4 = 3.5, min = 2, max = 5.
// ```
//
// The evicted 1 is folded back out of both running sums. Thus the mean cannot drift toward it.
void test_window_evicts_the_oldest_sample(void)
{
    window_init(4);
    push(1.0f);
    push(2.0f);
    push(3.0f);
    push(4.0f);

    TelemetryV.window.w = &g_w;
    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(2.5f, TelemetryV.f32); // (1+2+3+4)/4

    push(5.0f);
    TelemetryV.window.w = &g_w;
    Telemetry.window_count(telemetry_work);
    TEST_ASSERT_EQUAL_UINT16(4u, TelemetryV.u16);

    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(3.5f, TelemetryV.f32);

    Telemetry.window_min(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(2.0f, TelemetryV.f32);

    Telemetry.window_max(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(5.0f, TelemetryV.f32);
}

// The count grows one per push and stops at the capacity, never past it.
void test_window_count_stops_at_capacity(void)
{
    window_init(3);
    for (embed_u16 i = 0; i < 10; i++)
    {
        push((float)i);
        TelemetryV.window.w = &g_w;
        Telemetry.window_count(telemetry_work);
        const embed_u16 want = (embed_u16)((i + 1u) < 3u ? (i + 1u) : 3u);
        TEST_ASSERT_EQUAL_UINT16(want, TelemetryV.u16);
    }
}

// Every sample the same: the variance is zero by definition, and rounding must not carry it below
// zero, which would make the standard deviation a NaN.
void test_window_variance_of_a_constant_is_zero(void)
{
    window_init(8);
    for (int i = 0; i < 8; i++)
    {
        push(1000000.0f);
    }
    TelemetryV.window.w = &g_w;
    Telemetry.window_variance(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, TelemetryV.f32);

    Telemetry.window_stddev(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, TelemetryV.f32);
}

// One sample is a whole window: the mean is that sample, the variance zero, min and max both it.
void test_window_of_one_sample(void)
{
    window_init(8);
    push(-3.5f);
    TelemetryV.window.w = &g_w;
    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(-3.5f, TelemetryV.f32);
    Telemetry.window_variance(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, TelemetryV.f32);
    Telemetry.window_min(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(-3.5f, TelemetryV.f32);
    Telemetry.window_max(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(-3.5f, TelemetryV.f32);
}

// An empty window has no mean to report. Thus every statistic refuses and not dividing by zero.
void test_window_statistics_need_a_sample(void)
{
    window_init(8);
    TelemetryV.window.w = &g_w;

    Telemetry.window_count(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok); // the count itself is known: it is zero
    TEST_ASSERT_EQUAL_UINT16(0u, TelemetryV.u16);

    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_variance(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_stddev(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_min(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_max(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
}

// An init re-empties a window that already held samples. Thus the previous run's sums cannot leak
// into the next one.
void test_window_init_empties_the_window(void)
{
    window_init(8);
    push(100.0f);
    push(200.0f);
    window_init(8);

    TelemetryV.window.w = &g_w;
    Telemetry.window_count(telemetry_work);
    TEST_ASSERT_EQUAL_UINT16(0u, TelemetryV.u16);

    push(1.0f);
    TelemetryV.window.w = &g_w;
    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(1.0f, TelemetryV.f32);
}

// A push with no storage bound, and a zero capacity, are both refused: there is nowhere to put the
// sample and no window to summarize.
void test_window_push_needs_bound_storage(void)
{
    TelemetryV.window.w = &g_w;
    TelemetryV.window.buf = EMBED_NULL;
    TelemetryV.window.cap = 8;
    Telemetry.window_init(telemetry_work);
    push(1.0f);
    TEST_ASSERT_FALSE(TelemetryV.ok);

    window_init(0);
    push(1.0f);
    TEST_ASSERT_FALSE(TelemetryV.ok);
}

// The first difference over the elapsed seconds:
//
// ```
//   10 at t = 1000 ms is the first sample. Thus there is nothing to difference against: 0.
//   20 at t = 2000 ms: (20 - 10) / ((2000 - 1000)/1000) = 10 / 1 = 10 units per second.
//   20 at t = 2500 ms: (20 - 20) / 0.5                  =  0.
//   15 at t = 3500 ms: (15 - 20) / 1                    = -5. Thus a falling value reads negative.
// ```
void test_rate_is_the_first_difference_per_second(void)
{
    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);

    TEST_ASSERT_EQUAL_FLOAT(0.0f, rate(10.0f, 1000u));
    TEST_ASSERT_EQUAL_FLOAT(10.0f, rate(20.0f, 2000u));
    TEST_ASSERT_EQUAL_FLOAT(0.0f, rate(20.0f, 2500u));
    TEST_ASSERT_EQUAL_FLOAT(-5.0f, rate(15.0f, 3500u));
}

// A quarter second is a quarter of the divisor: 5 over 0.25 s is 20 per second.
void test_rate_scales_a_sub_second_interval(void)
{
    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    (void)rate(0.0f, 0u);
    TEST_ASSERT_EQUAL_FLOAT(20.0f, rate(5.0f, 250u));
}

// Two samples at the same millisecond have no elapsed time to divide by. Thus the rate is reported
// as zero and not an infinity.
void test_rate_of_a_zero_interval_is_zero(void)
{
    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    (void)rate(1.0f, 5000u);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, rate(9.0f, 5000u));
}

// The millisecond count is unsigned. Thus its difference is taken modulo 2^32 and a counter rollover
// subtracts correctly:
//
// ```
//   last = 2^32 - 500 = 4294966796, now = 500
//   (uint32)(500 - 4294966796) = 500 - 4294966796 + 4294967296 = 1000 ms
// ```
//
// so a rise of 10 over that interval is 10 per second, exactly as if the counter had not wrapped.
void test_rate_across_a_counter_rollover(void)
{
    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    (void)rate(100.0f, 4294966796u);
    TEST_ASSERT_EQUAL_FLOAT(10.0f, rate(110.0f, 500u));
}

// An init drops the prior sample. Thus the next update primes and not differencing against a
// value from the last run.
void test_rate_init_drops_the_prior_sample(void)
{
    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    (void)rate(0.0f, 0u);
    (void)rate(1000.0f, 1000u);

    TelemetryV.rate.r = &g_r;
    Telemetry.rate_init(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, rate(50.0f, 2000u));
    TEST_ASSERT_EQUAL_FLOAT(0.0f, rate(50.0f, 3000u));
}

// The trapezoidal rule integrates a rate over time: each step adds the mean of its two endpoints
// multiplied by the elapsed seconds. Rates 0, 10, 10 one second apart:
//
// ```
//   step 1 (0 -> 10 over 1 s): (0 + 10)/2 * 1  =  5, total  5
//   step 2 (10 -> 10 over 1 s): (10 + 10)/2 * 1 = 10, total 15
// ```
//
// A rectangle rule taking the new endpoint alone would report 10 then 20.
// The total is SenML's Sum: the integrated sum of the values over time (RFC 8428 sec 4.2).
void test_totalizer_is_the_trapezoidal_integral(void)
{
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_init(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);

    // The first sample only seeds an endpoint. Thus nothing is integrated yet.
    TEST_ASSERT_EQUAL_FLOAT(0.0f, (float)integrate(0.0f, 0u));
    TEST_ASSERT_EQUAL_FLOAT(5.0f, (float)integrate(10.0f, 1000u));
    TEST_ASSERT_EQUAL_FLOAT(15.0f, (float)integrate(10.0f, 2000u));

    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_total(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_FLOAT(15.0f, (float)TelemetryV.f64);
}

// A rate held constant integrates to rate multiplied by elapsed time, whatever the step count:
// 100 per second over ten one-second steps is 1000, in rate units multiplied by seconds.
void test_totalizer_of_a_constant_rate(void)
{
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_init(telemetry_work);
    (void)integrate(100.0f, 0u);
    for (embed_u32 i = 1; i <= 10u; i++)
    {
        (void)integrate(100.0f, i * 1000u);
    }
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_total(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(1000.0f, (float)TelemetryV.f64);
}

// A negative rate takes the total back down: 10 for a second then -10 for a second nets to zero.
//   step 1 (0 -> 10 over 1 s):  (0 + 10)/2   =  5
//   step 2 (10 -> -10 over 1 s): (10 - 10)/2 =  0, total 5
//   step 3 (-10 -> 0 over 1 s):  (-10 + 0)/2 = -5, total 0
void test_totalizer_integrates_a_negative_rate(void)
{
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_init(telemetry_work);
    (void)integrate(0.0f, 0u);
    TEST_ASSERT_EQUAL_FLOAT(5.0f, (float)integrate(10.0f, 1000u));
    TEST_ASSERT_EQUAL_FLOAT(5.0f, (float)integrate(-10.0f, 2000u));
    TEST_ASSERT_EQUAL_FLOAT(0.0f, (float)integrate(0.0f, 3000u));
}

// A reset zeroes the running total and drops the prior rate sample. Thus the next add seeds an
// endpoint instead of integrating across the gap.
void test_totalizer_reset(void)
{
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_init(telemetry_work);
    (void)integrate(10.0f, 0u);
    (void)integrate(10.0f, 1000u);

    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_reset(telemetry_work);
    TEST_ASSERT_TRUE(TelemetryV.ok);

    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_total(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, (float)TelemetryV.f64);

    TEST_ASSERT_EQUAL_FLOAT(0.0f, (float)integrate(10.0f, 9000u));
    TEST_ASSERT_EQUAL_FLOAT(10.0f, (float)integrate(10.0f, 10000u));
}

// The totalizer takes the same unsigned difference the rate does. Thus a counter rollover integrates
// one second, not 2^32 milliseconds:
//
// ```
//   last = 4294966796, now = 500 -> 1000 ms, at a constant 10 per second, adds 10.
// ```
void test_totalizer_across_a_counter_rollover(void)
{
    TelemetryV.totalizer.t = &g_t;
    Telemetry.totalizer_init(telemetry_work);
    (void)integrate(10.0f, 4294966796u);
    TEST_ASSERT_EQUAL_FLOAT(10.0f, (float)integrate(10.0f, 500u));
}

// Every call names its accumulator through the handle; a null one is reported, not written through.
void test_calls_refuse_a_null_accumulator(void)
{
    TelemetryV.window.w = EMBED_NULL;
    Telemetry.window_init(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_push(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.window_count(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_UINT16(0u, TelemetryV.u16);

    TelemetryV.rate.r = EMBED_NULL;
    Telemetry.rate_init(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.rate_update(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    TEST_ASSERT_EQUAL_FLOAT(0.0f, TelemetryV.f32);

    TelemetryV.totalizer.t = EMBED_NULL;
    Telemetry.totalizer_init(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.totalizer_add(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
    Telemetry.totalizer_total(telemetry_work);
    TEST_ASSERT_FALSE(TelemetryV.ok);
}

// Two windows over separate storage do not share sums: the accumulator is the caller's, and the
// module holds nothing between calls.
void test_two_windows_are_independent(void)
{
    static TelemetryWindow other;
    static float other_buf[4];

    window_init(8);
    push(10.0f);
    push(20.0f);

    TelemetryV.window.w = &other;
    TelemetryV.window.buf = other_buf;
    TelemetryV.window.cap = 4;
    Telemetry.window_init(telemetry_work);
    TelemetryV.window.w = &other;
    TelemetryV.window.sample = 1.0f;
    Telemetry.window_push(telemetry_work);

    TelemetryV.window.w = &other;
    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(1.0f, TelemetryV.f32);

    TelemetryV.window.w = &g_w;
    Telemetry.window_mean(telemetry_work);
    TEST_ASSERT_EQUAL_FLOAT(15.0f, TelemetryV.f32);
}
