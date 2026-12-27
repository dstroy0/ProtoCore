// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for adaptive mDNS beacon scheduling
// (network_drivers/application/mdns_adaptive/mdns_adaptive.h).
//
// RFC 6762 sec 10 publishes the record lifetimes that this schedule follows. A Multicast DNS record that names a
// host SHOULD carry a TTL of 120 seconds, and each other record 75 minutes. The backoff and recovery rules are the
// rules of the module. Thus those cases are PROPERTIES.
//
// test_the_refresher_is_half_the_rfc6762_record_lifetime is the most important case. A cache removes a record when
// its TTL ends. Thus the refresher must fire inside the lifetime that the RFC names. The comment below turns the two
// published TTLs into milliseconds by arithmetic. The case does not ask the code for those values.

#include "network_drivers/application/mdns_adaptive/mdns_adaptive.h"
#include "network_drivers/physical/physical/physical.h" // the mock radio: its channel, and its frame delivery
#include "server/clock/clock.h"                         // Clock.millis: the stamp that begin and tick read

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 6762 sec 10: 120 s for a record naming a host, 75 minutes for every other record. Half of
// each, in milliseconds:
//
// ```
//   120 s          -> 120 * 1000 / 2                 =      60000 ms
//   75 min = 4500 s -> 4500 * 1000 / 2               =    2250000 ms
// ```
//
// The saturation boundary comes from the return width: half_ms = ttl_s * 500 must fit a uint32. Thus the largest
// exact answer is at ttl_s = floor(0xFFFFFFFF / 500) = 8589934, which gives 4294967000. One second more overflows
// and clamps.
void test_the_refresher_is_half_the_rfc6762_record_lifetime(void)
{
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 120;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(60000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 4500;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(2250000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 0;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(0u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 1;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(500u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 8589934;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(4294967000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 8589935;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.refresh_interval_args.ttl_s = 0xFFFFFFFFu;
    MdnsAdaptive.refresh_interval(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, MdnsAdaptiveV.ms);
}

// The floor is the nominal cadence, and the ceiling can never be below it. Thus a bad pair of settings
// cannot produce an interval that skips the refresher entirely. A zero threshold would make every
// sample count as contention. Thus the call sets it to one.
void test_init_cannot_produce_a_ceiling_below_the_floor(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 60000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 240000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(60000u, b.base_ms);
    TEST_ASSERT_EQUAL_UINT32(240000u, b.max_ms);
    TEST_ASSERT_EQUAL_UINT32(60000u, b.cur_ms); // starts at the nominal cadence
    TEST_ASSERT_EQUAL_UINT16(40u, b.hi_thresh);

    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 60000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 0u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(60000u, b.max_ms); // the call moves the ceiling up to the floor
    TEST_ASSERT_EQUAL_UINT32(60000u, b.cur_ms);
    TEST_ASSERT_EQUAL_UINT16(1u, b.hi_thresh);
}

// Contention at or above the threshold doubles the interval. The interval stops at the ceiling, and does not go
// past it or wrap.
void test_contention_backs_the_interval_off_to_the_ceiling(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());

    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 40u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(2000u, MdnsAdaptiveV.ms); // at the threshold
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(4000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(8000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(8000u, MdnsAdaptiveV.ms); // stays at the ceiling
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0xFFFFu;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(8000u, MdnsAdaptiveV.ms);

    // A ceiling that is not twice the floor is still exact: the step clamps the double, and does not round it up.
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 1500u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 1u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 1u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1500u, MdnsAdaptiveV.ms);

    // A base near the top of the range doubles into an overflow, which lands on the ceiling too.
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 0x90000000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 0xF0000000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 1u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 1u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(0xF0000000u, MdnsAdaptiveV.ms);
}

// Quiet air halves the interval back toward the nominal cadence and stops there: the recovery never
// announces faster than the base the caller asked for.
void test_quiet_air_recovers_the_interval_to_the_floor(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    (void)MdnsAdaptiveV.ms;
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    (void)MdnsAdaptiveV.ms;
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    (void)MdnsAdaptiveV.ms;
    TEST_ASSERT_EQUAL_UINT32(8000u, b.cur_ms);

    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(4000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(2000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1000u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1000u, MdnsAdaptiveV.ms); // stays at the floor

    // When half the interval goes below the floor, the step clamps it to the floor, and does not round it down.
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1500u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    (void)MdnsAdaptiveV.ms; // 3000
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 0u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1500u, MdnsAdaptiveV.ms);
}

// Between silence and the threshold, the interval does not change. Thus a moderately busy channel
// neither backs off nor recovers.
void test_moderate_contention_holds_the_interval(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = &b;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    (void)MdnsAdaptiveV.ms; // 2000
    for (embed_u16 c = 1; c < 40u; c++)
    {
        MdnsAdaptiveV.beacon_adapt_args.b = &b;
        MdnsAdaptiveV.beacon_adapt_args.contention = c;
        MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
        TEST_ASSERT_EQUAL_UINT32(2000u, MdnsAdaptiveV.ms);
    }
}

// The due test is modular subtraction. So it survives the millis() rollover: an announce scheduled
// across the wrap fires at the same elapsed time it would anywhere else.
void test_due_is_wrap_safe_across_the_millis_rollover(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());

    MdnsAdaptiveV.beacon_due_args.b = &b;
    MdnsAdaptiveV.beacon_due_args.last_ms = 5000u;
    MdnsAdaptiveV.beacon_due_args.now_ms = 5999u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.beacon_due_args.b = &b;
    MdnsAdaptiveV.beacon_due_args.last_ms = 5000u;
    MdnsAdaptiveV.beacon_due_args.now_ms = 6000u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok); // exactly the interval
    MdnsAdaptiveV.beacon_due_args.b = &b;
    MdnsAdaptiveV.beacon_due_args.last_ms = 5000u;
    MdnsAdaptiveV.beacon_due_args.now_ms = 60000u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);

    // The last announce sits 256 ms before the wrap. Thus the 1000 ms interval expires 744 ms after
    // the counter restarts: 0xFFFFFFFF - 0xFFFFFF00 + 1 = 256, and 1000 - 256 = 744 = 0x2E8.
    const embed_u32 last = 0xFFFFFF00u;
    MdnsAdaptiveV.beacon_due_args.b = &b;
    MdnsAdaptiveV.beacon_due_args.last_ms = last;
    MdnsAdaptiveV.beacon_due_args.now_ms = 0x000002E7u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok); //  999 ms elapsed
    MdnsAdaptiveV.beacon_due_args.b = &b;
    MdnsAdaptiveV.beacon_due_args.last_ms = last;
    MdnsAdaptiveV.beacon_due_args.now_ms = 0x000002E8u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok); // 1000 ms elapsed
}

// A sleep that would carry the record past its refresh point announces first. Thus the record lasts through the
// sleep, and does not end while the radio is off.
void test_a_sleep_that_would_lapse_the_record_announces_first(void)
{
    MdnsBeacon b;
    MdnsAdaptiveV.beacon_init_args.b = &b;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());

    // 200 ms since the last announce: a 799 ms sleep lands short of the interval, an 800 ms sleep
    // reaches it exactly.
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 1200u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 799u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 1200u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 800u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 1200u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 100000u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);

    // No sleep at all is the plain due test.
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 1200u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 0u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 2000u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 0u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);

    // The sum of the elapsed time and the sleep is wider than the counter. Thus a sleep near the full range
    // cannot wrap back under the interval and skip the announce.
    MdnsAdaptiveV.beacon_presleep_due_args.b = &b;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 1000u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 1200u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 0xFFFFFFFFu;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
}

// A window reports the frames counted in it and starts the next one; before the window closes there
// is nothing to report.
void test_the_sampling_window_reports_the_frames_it_counted(void)
{
    MdnsContentionWindow w;
    embed_u16 got = 0xAAAA;

    MdnsAdaptiveV.contention_init_args.w = &w;
    MdnsAdaptiveV.contention_init_args.window_ms = 1000u;
    MdnsAdaptiveV.contention_init_args.frames_now = 500u;
    MdnsAdaptiveV.contention_init_args.now_ms = 10000u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1000u, w.window_ms);

    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 700u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 10999u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xAAAA, got); // untouched while the window is open

    // 700 - 500 = 200 frames in the window that just closed.
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 700u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 11000u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
    TEST_ASSERT_EQUAL_UINT16(200u, got);

    // The next window starts from the last report. Thus counts do not accumulate.
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 730u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 12000u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
    TEST_ASSERT_EQUAL_UINT16(30u, got);

    // More frames than the uint16 the adapt step takes: saturated, never truncated to the low bits.
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 730u + 0x10000u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 13000u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, got);

    // A zero window length falls back to one second.
    MdnsAdaptiveV.contention_init_args.w = &w;
    MdnsAdaptiveV.contention_init_args.window_ms = 0u;
    MdnsAdaptiveV.contention_init_args.frames_now = 0u;
    MdnsAdaptiveV.contention_init_args.now_ms = 0u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(1000u, w.window_ms);
}

// Both the frame counter and the clock wrap, and the modular difference reports the true count
// across either one.
void test_the_sampling_window_is_wrap_safe(void)
{
    MdnsContentionWindow w;
    embed_u16 got = 0;

    // The frame counter wraps inside the window: 0x20 - 0xFFFFFFF0 = 0x30 frames.
    MdnsAdaptiveV.contention_init_args.w = &w;
    MdnsAdaptiveV.contention_init_args.window_ms = 1000u;
    MdnsAdaptiveV.contention_init_args.frames_now = 0xFFFFFFF0u;
    MdnsAdaptiveV.contention_init_args.now_ms = 0u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 0x20u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 1000u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok);
    TEST_ASSERT_EQUAL_UINT16(0x30u, got);

    // The clock wraps inside the window: the case takes the sample 256 ms before the wrap. Thus the 1000 ms
    // window closes 744 ms after the counter restarts (1000 - 256 = 744 = 0x2E8).
    MdnsAdaptiveV.contention_init_args.w = &w;
    MdnsAdaptiveV.contention_init_args.window_ms = 1000u;
    MdnsAdaptiveV.contention_init_args.frames_now = 0u;
    MdnsAdaptiveV.contention_init_args.now_ms = 0xFFFFFF00u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 5u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 0x000002E7u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok); //  999 ms
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 5u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 0x000002E8u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(MdnsAdaptiveV.ok); // 1000 ms
    TEST_ASSERT_EQUAL_UINT16(5u, got);
}

// Each entry point reports a null handle, and does not read through it.
void test_null_handles_are_refused(void)
{
    embed_u16 got = 0;
    MdnsContentionWindow w;
    MdnsAdaptiveV.contention_init_args.w = &w;
    MdnsAdaptiveV.contention_init_args.window_ms = 1000u;
    MdnsAdaptiveV.contention_init_args.frames_now = 0u;
    MdnsAdaptiveV.contention_init_args.now_ms = 0u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());

    MdnsAdaptiveV.beacon_init_args.b = EMBED_NULL;
    MdnsAdaptiveV.beacon_init_args.base_ms = 1000u;
    MdnsAdaptiveV.beacon_init_args.max_ms = 8000u;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = 40u;
    MdnsAdaptive.beacon_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.beacon_adapt_args.b = EMBED_NULL;
    MdnsAdaptiveV.beacon_adapt_args.contention = 100u;
    MdnsAdaptive.beacon_adapt(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(0u, MdnsAdaptiveV.ms);
    MdnsAdaptiveV.beacon_due_args.b = EMBED_NULL;
    MdnsAdaptiveV.beacon_due_args.last_ms = 0u;
    MdnsAdaptiveV.beacon_due_args.now_ms = 100000u;
    MdnsAdaptive.beacon_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.beacon_presleep_due_args.b = EMBED_NULL;
    MdnsAdaptiveV.beacon_presleep_due_args.last_ms = 0u;
    MdnsAdaptiveV.beacon_presleep_due_args.now_ms = 0u;
    MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms = 100000u;
    MdnsAdaptive.beacon_presleep_due(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);

    MdnsAdaptiveV.contention_init_args.w = EMBED_NULL;
    MdnsAdaptiveV.contention_init_args.window_ms = 1000u;
    MdnsAdaptiveV.contention_init_args.frames_now = 0u;
    MdnsAdaptiveV.contention_init_args.now_ms = 0u;
    MdnsAdaptive.contention_init(protocore_mdns_adaptive_span());
    MdnsAdaptiveV.contention_sample_args.w = EMBED_NULL;
    MdnsAdaptiveV.contention_sample_args.frames_now = 100u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 100000u;
    MdnsAdaptiveV.contention_sample_args.out = &got;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
    MdnsAdaptiveV.contention_sample_args.w = &w;
    MdnsAdaptiveV.contention_sample_args.frames_now = 100u;
    MdnsAdaptiveV.contention_sample_args.now_ms = 100000u;
    MdnsAdaptiveV.contention_sample_args.out = EMBED_NULL;
    MdnsAdaptive.contention_sample(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(MdnsAdaptiveV.ok);
}

// ---- the live schedule: begin, tick and end over the radio of the physical layer -----------------------------------
//
// The mock radio of the physical layer reports the channel of the station, and it delivers each frame to the capture
// sink of this module. RFC 6762 sec 10: a host record carries a TTL of 120 s. The floor of the schedule is half of
// it, 60000 ms, and the ceiling is 7/8 of it, 105000 ms.

#define LIVE_TTL_S 120u
#define LIVE_FLOOR_MS 60000u
#define LIVE_CEILING_MS 105000u

static const embed_u8 LIVE_FRAME[1] = {0x80u};

static MdnsAdaptiveCfg live_cfg(void)
{
    MdnsAdaptiveCfg cfg;
    cfg.key = "path";
    cfg.value = "/";
    cfg.ttl_s = LIVE_TTL_S;
    cfg.max_interval_ms = 200000u; // past 7/8 of the TTL. Thus the ceiling of the TTL holds
    cfg.hi_contention = 5u;
    cfg.window_ms = 1000u;
    return cfg;
}

static void live_clock(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static embed_bool live_begin(const MdnsAdaptiveCfg *cfg)
{
    MdnsAdaptiveV.begin_args.cfg = cfg;
    MdnsAdaptive.begin(protocore_mdns_adaptive_span());
    return MdnsAdaptiveV.ok;
}

static void live_tick(embed_u32 ms)
{
    live_clock(ms);
    MdnsAdaptive.tick(protocore_mdns_adaptive_span());
}

static embed_u32 live_interval(void)
{
    MdnsAdaptive.interval_ms(protocore_mdns_adaptive_span());
    return MdnsAdaptiveV.ms;
}

static embed_u32 live_announces(void)
{
    MdnsAdaptive.announces(protocore_mdns_adaptive_span());
    return MdnsAdaptiveV.ms;
}

static void live_frames(unsigned count)
{
    for (unsigned i = 0; i < count; i++)
    {
        TEST_ASSERT_TRUE(protocore_phy_mock_deliver(LIVE_FRAME, (embed_u16)EMBED_SIZEOF(LIVE_FRAME), -60, 0));
    }
}

// Begin stops a null config, and a station with no channel. It also stops a second begin while the schedule runs.
void test_begin_needs_a_config_and_a_station_on_a_channel(void)
{
    const MdnsAdaptiveCfg cfg = live_cfg();
    live_clock(0u);
    TEST_ASSERT_FALSE(live_begin(EMBED_NULL));
    protocore_phy_mock_radio_down();
    TEST_ASSERT_FALSE(live_begin(&cfg));

    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    TEST_ASSERT_TRUE(live_begin(&cfg));
    TEST_ASSERT_EQUAL_UINT32(LIVE_FLOOR_MS, live_interval());
    TEST_ASSERT_FALSE(live_begin(&cfg));
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}

// The frames that the radio delivers in one window are the contention of that window. A busy window backs the
// interval off, and the ceiling at 7/8 of the TTL holds it. A quiet window brings it back to the floor.
void test_a_tick_samples_the_air_and_moves_the_interval(void)
{
    const MdnsAdaptiveCfg cfg = live_cfg();
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));

    live_frames(10u);
    live_tick(999u); // the window is not over
    MdnsAdaptive.contention(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT16(0u, MdnsAdaptiveV.value);
    TEST_ASSERT_EQUAL_UINT32(LIVE_FLOOR_MS, live_interval());

    live_tick(1000u);
    MdnsAdaptive.contention(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT16(10u, MdnsAdaptiveV.value);
    TEST_ASSERT_EQUAL_UINT32(LIVE_CEILING_MS, live_interval()); // 120000 is past the ceiling

    live_tick(2000u); // no frame in this window
    MdnsAdaptive.contention(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT16(0u, MdnsAdaptiveV.value);
    TEST_ASSERT_EQUAL_UINT32(LIVE_FLOOR_MS, live_interval());
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}

// A ceiling of the caller below 7/8 of the TTL is the ceiling of the backoff.
void test_a_lower_ceiling_of_the_caller_holds_the_backoff(void)
{
    MdnsAdaptiveCfg cfg = live_cfg();
    cfg.max_interval_ms = 80000u;
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));
    live_frames(10u);
    live_tick(1000u);
    TEST_ASSERT_EQUAL_UINT32(80000u, live_interval());
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}

// A station that loses its link reports channel 0. The tick then moves no capture, and the schedule holds.
void test_a_tick_without_a_channel_keeps_the_schedule(void)
{
    const MdnsAdaptiveCfg cfg = live_cfg();
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));
    protocore_phy_mock_radio_down();
    live_tick(1000u);
    const embed_u32 interval = live_interval();
    const embed_u32 announces = live_announces();
    (void)init_wifi_radio_physical(6u);
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT32(LIVE_FLOOR_MS, interval);
    TEST_ASSERT_EQUAL_UINT32(0u, announces);
}

// 7/8 of a TTL of 0xFFFFFFFF s is past 32 bits of milliseconds. Thus the ceiling of the TTL saturates, and the
// ceiling of the caller holds the backoff.
void test_a_ttl_past_32_bits_of_milliseconds_saturates_the_ceiling(void)
{
    MdnsAdaptiveCfg cfg = live_cfg();
    cfg.ttl_s = 0xFFFFFFFFu;
    cfg.max_interval_ms = 0xFFFFFFFFu;
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, live_interval());
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}

// A tick announces once each interval, and not before. When the station roams to another channel, the capture follows
// it, and the frames of the new channel still count.
void test_a_tick_announces_each_interval_and_follows_a_roam(void)
{
    const MdnsAdaptiveCfg cfg = live_cfg();
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));

    live_tick(LIVE_FLOOR_MS - 1u);
    TEST_ASSERT_EQUAL_UINT32(0u, live_announces());
    live_tick(LIVE_FLOOR_MS);
    TEST_ASSERT_EQUAL_UINT32(1u, live_announces());
    live_tick(LIVE_FLOOR_MS + 1u);
    TEST_ASSERT_EQUAL_UINT32(1u, live_announces());

    TEST_ASSERT_TRUE(init_wifi_radio_physical(11u));
    live_tick(LIVE_FLOOR_MS + 2000u);
    live_frames(3u);
    live_tick(LIVE_FLOOR_MS + 3000u);
    MdnsAdaptive.contention(protocore_mdns_adaptive_span());
    TEST_ASSERT_EQUAL_UINT16(3u, MdnsAdaptiveV.value);
    TEST_ASSERT_EQUAL_UINT8(11u, protocore_net_channel());
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}

// End stops the capture. A frame then reaches nothing, a tick does nothing, and a second end does nothing.
void test_end_stops_the_capture_and_the_schedule(void)
{
    const MdnsAdaptiveCfg cfg = live_cfg();
    TEST_ASSERT_TRUE(init_wifi_radio_physical(6u));
    live_clock(0u);
    TEST_ASSERT_TRUE(live_begin(&cfg));
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
    TEST_ASSERT_FALSE(protocore_phy_mock_deliver(LIVE_FRAME, (embed_u16)EMBED_SIZEOF(LIVE_FRAME), -60, 0));

    live_tick(LIVE_FLOOR_MS * 2u);
    TEST_ASSERT_EQUAL_UINT32(0u, live_announces());
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
    TEST_ASSERT_TRUE(live_begin(&cfg)); // the schedule starts again after an end
    MdnsAdaptive.end(protocore_mdns_adaptive_span());
}
