// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SEN0192 motion-presence tracker (server/peripherals/sen0192/sen0192.h).
//
// The SEN0192 is a 10.525 GHz Doppler module with one digital OUT line and no protocol at all.
// There is no standard to quote and no published vector to reproduce. Thus every expectation here is
// a PROPERTY of the state machine the header specifies: presence asserts on an active-level
// sample, is held for hold_ms past the last active sample, clears once that window is exceeded,
// counts one event per clear-to-present edge, and honors the configured OUT polarity.
//
// The module gives a stream of Doppler returns, and the hold makes one presence of them. The case
// test_presence_is_held_then_clears_at_the_window has the two sides of the end of the hold.

#include "protocore_net_host.h" // the pins and the clock of the host
#include "server/peripherals/sen0192/sen0192.h"

#include <unity.h>

#define HOLD 2000u

void setUp(void)
{
}
void tearDown(void)
{
}

static Sen0192Motion g_m;

// A tracker that has sampled nothing reports absent and has seen no events. Thus a poll loop never
// publishes presence it has not measured.
void test_fresh_tracker_is_absent(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);
    embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(0, sen0192_n);
    TEST_ASSERT_EQUAL_UINT32(HOLD, g_m.hold_ms);

    // and a tick before any sample cannot assert or clear anything
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 100000);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(0, sen0192_n);
}

// The first active sample raises presence and reports the edge. Further active samples while
// already present report no edge. Thus a caller publishes one event per arrival.
void test_first_active_sample_is_the_only_edge(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1000);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_TRUE(sen0192_ok);
    embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(1, sen0192_n);

    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1100);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1200);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(1, sen0192_n);
}

// Presence survives the whole hold window measured from the last active sample and clears once it
// is exceeded - at hold + 1, not at hold.
void test_presence_is_held_then_clears_at_the_window(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1000);
    TEST_ASSERT_TRUE(sen0192_ok);

    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 1000 + HOLD - 1);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 1000 + HOLD);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 1000 + HOLD + 1);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);

    // an inactive sample ages presence out the same way a bare tick does
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1000);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_FALSE, 1000 + HOLD);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_FALSE, 1000 + HOLD + 1);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);
}

// Each active sample restarts the window. Thus a gap shorter than the hold does not break presence
// and does not raise a second event.
void test_active_samples_extend_one_span(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 0);
    TEST_ASSERT_TRUE(sen0192_ok);
    for (embed_u32 t = 1500; t <= 15000; t += 1500)
    {
        embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, t);
        TEST_ASSERT_FALSE(sen0192_ok);
        sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
        TEST_ASSERT_TRUE(sen0192_ok);
    }
    embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(1, sen0192_n);
    // and the window still runs from the last of them
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 15000 + HOLD);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 15000 + HOLD + 1);
    TEST_ASSERT_FALSE(sen0192_ok);
}

// A second arrival after presence has cleared is a second event. Thus the count tracks arrivals
// and not samples.
void test_events_count_arrivals(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    for (embed_u32 k = 0; k < 4; k++)
    {
        const embed_u32 base = k * 100000u;
        embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, base);
        TEST_ASSERT_TRUE(sen0192_ok);
        embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
        TEST_ASSERT_EQUAL_UINT32(k + 1, sen0192_n);
        sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, base + HOLD + 1);
        TEST_ASSERT_FALSE(sen0192_ok);
    }
}

// The OUT polarity is configurable. Thus with active_high false a LOW sample is the motion one and a
// HIGH sample is the idle one. A tracker wired the wrong way round reports the room occupied
// whenever nothing is moving.
void test_polarity_selects_the_active_level(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_FALSE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 0);
    TEST_ASSERT_FALSE(sen0192_ok); // HIGH is idle here
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);
    embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(0, sen0192_n);

    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_FALSE, 100);
    TEST_ASSERT_TRUE(sen0192_ok); // LOW is motion
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(1, sen0192_n);

    sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 100 + HOLD + 1);
    TEST_ASSERT_FALSE(sen0192_ok);
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_FALSE(sen0192_ok);
}

// The age is time since the last active sample, and it is 0 and not a huge number before any
// sample has been taken - a caller reading it as "seconds since motion" must not be told the
// sensor has been quiet since the epoch when it has simply never been read.
void test_active_age(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_u32 sen0192_ms = Sen0192.motion_active_age_ms(protocore_sen0192_span(), &g_m, 500000);
    TEST_ASSERT_EQUAL_UINT32(0, sen0192_ms);

    Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1000);
    sen0192_ms = Sen0192.motion_active_age_ms(protocore_sen0192_span(), &g_m, 1000);
    TEST_ASSERT_EQUAL_UINT32(0, sen0192_ms);
    sen0192_ms = Sen0192.motion_active_age_ms(protocore_sen0192_span(), &g_m, 1750);
    TEST_ASSERT_EQUAL_UINT32(750, sen0192_ms);

    // an inactive sample does not reset it
    Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_FALSE, 1750);
    sen0192_ms = Sen0192.motion_active_age_ms(protocore_sen0192_span(), &g_m, 1900);
    TEST_ASSERT_EQUAL_UINT32(900, sen0192_ms);
}

// Every elapsed-time test is an unsigned difference. Thus a millis() rollover between the last
// active sample and the tick still yields the true interval instead of clearing presence 49 days
// early or holding it for 49 days.
void test_timing_survives_the_millis_rollover(void)
{
    const embed_u32 t0 = 0xFFFFFF00u; // 256 ms of the 32-bit range left
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, t0);
    TEST_ASSERT_TRUE(sen0192_ok);

    embed_u32 sen0192_ms = Sen0192.motion_active_age_ms(protocore_sen0192_span(), &g_m, t0 + HOLD);
    TEST_ASSERT_EQUAL_UINT32(HOLD, sen0192_ms);
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, t0 + HOLD);
    TEST_ASSERT_TRUE(sen0192_ok); // 0x000006D0, already wrapped
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, t0 + HOLD + 1);
    TEST_ASSERT_FALSE(sen0192_ok);
}

// A zero hold makes presence last exactly as long as the samples do: the next tick at any later
// instant clears it.
void test_zero_hold_clears_on_the_next_tick(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, 0, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 1000);
    TEST_ASSERT_TRUE(sen0192_ok);
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 1000);
    TEST_ASSERT_TRUE(sen0192_ok); // same instant, nothing elapsed
    sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 1001);
    TEST_ASSERT_FALSE(sen0192_ok);
}

// A repeated timestamp is harmless: it neither clears presence nor counts a second arrival.
void test_repeated_timestamps_are_harmless(void)
{
    Sen0192.motion_init(protocore_sen0192_span(), &g_m, HOLD, EMBED_TRUE);
    embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 5000);
    TEST_ASSERT_TRUE(sen0192_ok);
    for (int i = 0; i < 5; i++)
    {
        embed_bool sen0192_ok = Sen0192.motion_update(protocore_sen0192_span(), &g_m, EMBED_TRUE, 5000);
        TEST_ASSERT_FALSE(sen0192_ok);
        sen0192_ok = Sen0192.motion_tick(protocore_sen0192_span(), &g_m, 5000);
        TEST_ASSERT_TRUE(sen0192_ok);
    }
    sen0192_ok = Sen0192.motion_present(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_TRUE(sen0192_ok);
    embed_u32 sen0192_n = Sen0192.motion_events(protocore_sen0192_span(), &g_m);
    TEST_ASSERT_EQUAL_UINT32(1, sen0192_n);
}

// The binding reads the pin and the clock itself. No server loop takes a reading here, and the presence ends all the
// same. A poll reports the start of a presence one time.
void test_the_pin_and_the_clock_drive_the_binding(void)
{
    embed_u8 *const work = protocore_sen0192_span();
    protocore_gpio_host_set(PROTOCORE_SEN0192_PIN, PROTOCORE_GPIO_HIGH);
    TEST_ASSERT_FALSE(Sen0192.poll(work)); // there is no pin before begin()
    protocore_gpio_host_set(PROTOCORE_SEN0192_PIN, PROTOCORE_GPIO_LOW);
    TEST_ASSERT_TRUE(Sen0192.begin(work));
    set_millis(1000u);
    TEST_ASSERT_FALSE(Sen0192.poll(work));
    TEST_ASSERT_FALSE(Sen0192.present(work));

    protocore_gpio_host_set(PROTOCORE_SEN0192_PIN, PROTOCORE_GPIO_HIGH);
    TEST_ASSERT_TRUE(Sen0192.poll(work));
    TEST_ASSERT_FALSE(Sen0192.poll(work));
    TEST_ASSERT_TRUE(Sen0192.present(work));

    protocore_gpio_host_set(PROTOCORE_SEN0192_PIN, PROTOCORE_GPIO_LOW);
    set_millis(1000u + PROTOCORE_SEN0192_HOLD_MS);
    TEST_ASSERT_FALSE(Sen0192.poll(work));
    TEST_ASSERT_TRUE(Sen0192.present(work));
    set_millis(1000u + PROTOCORE_SEN0192_HOLD_MS + 1u);
    TEST_ASSERT_FALSE(Sen0192.present(work));

    protocore_gpio_host_set(PROTOCORE_SEN0192_PIN, PROTOCORE_GPIO_HIGH);
    TEST_ASSERT_TRUE(Sen0192.poll(work));
    TEST_ASSERT_EQUAL_UINT32(2u, Sen0192.motion_count(work));
}
