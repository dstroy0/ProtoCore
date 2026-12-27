// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the pre/post-trigger window assembler (`server/signaling/trace_capture.h`).
//
// No standard publishes a capture-window layout. Thus every expectation here is category 3: a property that the
// assembler must keep, whatever the implementation.
//
// The main case is test_window_is_the_pre_roll_then_the_post_trigger_samples. The detection of the trigger comes after
// the pre-trigger samples went by. Thus the window is trustworthy only if the ring hands back the last
// pretrigger_samples IN ARRIVAL ORDER across a wrap. A ring read from the wrong cursor still fills a window of the
// right length, with the samples rotated.
//
// The env sizes PROTOCORE_TC_MAX_WINDOW_SAMPLES at 32.

#include "server/signaling/trace_capture/trace_capture.h"

#include <unity.h>

#define MAX_WINDOWS 8

static embed_u16 g_samples[MAX_WINDOWS][PROTOCORE_TC_MAX_WINDOW_SAMPLES];
static embed_u16 g_n_samples[MAX_WINDOWS];
static embed_u16 g_pre[MAX_WINDOWS];
static embed_u32 g_trace_id[MAX_WINDOWS];
static embed_word g_windows;
static void *g_ctx_seen;

static void on_window(const protocore_tc_window *w, void *ctx)
{
    if (g_windows >= MAX_WINDOWS)
    {
        return;
    }
    for (embed_u16 i = 0; i < w->n_samples && i < PROTOCORE_TC_MAX_WINDOW_SAMPLES; i++)
    {
        g_samples[g_windows][i] = w->samples[i];
    }
    g_n_samples[g_windows] = w->n_samples;
    g_pre[g_windows] = w->pretrigger_samples;
    g_trace_id[g_windows] = w->trace_id;
    g_ctx_seen = ctx;
    g_windows++;
}

static embed_bool begin(embed_u16 pre, embed_u16 post, void *ctx)
{
    static protocore_tc_config cfg;
    cfg.pretrigger_samples = pre;
    cfg.posttrigger_samples = post;
    cfg.sink = on_window;
    cfg.ctx = ctx;
    TraceCaptureV.cfg = &cfg;
    TraceCapture.begin(protocore_trace_capture_span());
    return TraceCaptureV.ok;
}

static embed_u16 feed(const embed_u16 *s, embed_u16 n)
{
    TraceCaptureV.feed.samples = s;
    TraceCaptureV.feed.n = n;
    TraceCapture.feed_in(protocore_trace_capture_span());
    return TraceCaptureV.accepted;
}

static embed_bool trigger(void)
{
    TraceCapture.trigger(protocore_trace_capture_span());
    return TraceCaptureV.ok;
}

static embed_bool capturing(void)
{
    TraceCapture.capturing(protocore_trace_capture_span());
    return TraceCaptureV.ok;
}

static protocore_tc_stats stats(void)
{
    protocore_tc_stats st;
    TraceCaptureV.feed.stats = &st;
    TraceCapture.get_stats(protocore_trace_capture_span());
    return st;
}

// An arm zeroes the whole capture: ring, cursors and tallies. Thus a begin/end pair gives each case a clean start. End
// alone only disarms.
void setUp(void)
{
    g_windows = 0;
    g_ctx_seen = EMBED_NULL;
    (void)begin(1, 1, EMBED_NULL);
    TraceCapture.end(protocore_trace_capture_span());
}
void tearDown(void)
{
    TraceCapture.end(protocore_trace_capture_span());
}

// The window goes across the trigger. Its first pretrigger_samples are the last samples that arrived BEFORE the
// trigger, oldest first. The rest are the samples that arrived after. Six samples through a four-deep ring leave
// 2,3,4,5, because the ring wrapped. Thus a read from the wrong cursor would give 4,5,2,3.
void test_window_is_the_pre_roll_then_the_post_trigger_samples(void)
{
    TEST_ASSERT_TRUE(begin(4, 4, EMBED_NULL));

    static const embed_u16 before[] = {0, 1, 2, 3, 4, 5};
    TEST_ASSERT_EQUAL_UINT16(6, feed(before, 6));
    TEST_ASSERT_FALSE(capturing());

    TEST_ASSERT_TRUE(trigger());
    TEST_ASSERT_TRUE(capturing());

    static const embed_u16 after[] = {100, 101, 102, 103};
    TEST_ASSERT_EQUAL_UINT16(4, feed(after, 4));
    TEST_ASSERT_FALSE(capturing()); // the window completed inside the feed

    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_UINT16(8, g_n_samples[0]);
    TEST_ASSERT_EQUAL_UINT16(4, g_pre[0]);
    TEST_ASSERT_EQUAL_UINT32(0u, g_trace_id[0]);

    static const embed_u16 want[] = {2, 3, 4, 5, 100, 101, 102, 103};
    for (int i = 0; i < 8; i++)
    {
        TEST_ASSERT_EQUAL_UINT16(want[i], g_samples[0][i]);
    }

    protocore_tc_stats st = stats();
    TEST_ASSERT_EQUAL_UINT32(1u, st.windows_completed);
    TEST_ASSERT_EQUAL_UINT32(0u, st.triggers_dropped);
    TEST_ASSERT_EQUAL_UINT32(0u, st.samples_dropped);
}

// A ring that did not wrap yet still reads oldest first. Two samples into a four-deep ring go to the front of the
// pre-roll. The two cleared samples of the ring sit behind them.
void test_a_partly_filled_pre_roll_still_reads_oldest_first(void)
{
    TEST_ASSERT_TRUE(begin(4, 2, EMBED_NULL));

    static const embed_u16 before[] = {77, 88};
    TEST_ASSERT_EQUAL_UINT16(2, feed(before, 2));
    TEST_ASSERT_TRUE(trigger());

    static const embed_u16 after[] = {1, 2};
    TEST_ASSERT_EQUAL_UINT16(2, feed(after, 2));

    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_UINT16(6, g_n_samples[0]);
    TEST_ASSERT_EQUAL_UINT16(0, g_samples[0][0]);
    TEST_ASSERT_EQUAL_UINT16(0, g_samples[0][1]);
    TEST_ASSERT_EQUAL_UINT16(77, g_samples[0][2]);
    TEST_ASSERT_EQUAL_UINT16(88, g_samples[0][3]);
    TEST_ASSERT_EQUAL_UINT16(1, g_samples[0][4]);
    TEST_ASSERT_EQUAL_UINT16(2, g_samples[0][5]);
}

// One capture in flight, fail-closed. The assembler refuses and counts a trigger while a window still fills. The window
// that was in fill completes with its own samples intact.
void test_a_second_trigger_is_refused_and_counted(void)
{
    TEST_ASSERT_TRUE(begin(2, 4, EMBED_NULL));

    static const embed_u16 before[] = {9, 8};
    (void)feed(before, 2);
    TEST_ASSERT_TRUE(trigger());
    TEST_ASSERT_FALSE(trigger());
    TEST_ASSERT_FALSE(trigger());

    protocore_tc_stats st = stats();
    TEST_ASSERT_EQUAL_UINT32(2u, st.triggers_dropped);
    TEST_ASSERT_EQUAL_size_t(0u, g_windows); // the window is not full yet

    static const embed_u16 after[] = {1, 2, 3, 4};
    (void)feed(after, 4);
    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_UINT16(9, g_samples[0][0]);
    TEST_ASSERT_EQUAL_UINT16(8, g_samples[0][1]);
    TEST_ASSERT_EQUAL_UINT16(1, g_samples[0][2]);
    TEST_ASSERT_EQUAL_UINT16(4, g_samples[0][5]);
}

// trace_id counts completed windows. Thus successive captures carry 0, 1, 2 and the tally agrees.
void test_trace_id_counts_completed_windows(void)
{
    TEST_ASSERT_TRUE(begin(1, 1, EMBED_NULL));
    for (embed_u16 i = 0; i < 3; i++)
    {
        const embed_u16 before[1] = {(embed_u16)(100 + i)};
        const embed_u16 after[1] = {(embed_u16)(200 + i)};
        (void)feed(before, 1);
        TEST_ASSERT_TRUE(trigger());
        (void)feed(after, 1);
    }

    TEST_ASSERT_EQUAL_size_t(3u, g_windows);
    for (embed_u32 i = 0; i < 3; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(i, g_trace_id[i]);
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(100 + i), g_samples[i][0]);
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(200 + i), g_samples[i][1]);
    }

    protocore_tc_stats st = stats();
    TEST_ASSERT_EQUAL_UINT32(3u, st.windows_completed);
}

// The assembler refuses an arm, and does not apply half of it, for each of these. They are no config, no sink, nothing
// to capture, or a window wider than the static storage.
void test_arming_is_refused_when_it_cannot_be_honored(void)
{
    TraceCaptureV.cfg = EMBED_NULL;
    TraceCapture.begin(protocore_trace_capture_span());
    TEST_ASSERT_FALSE(TraceCaptureV.ok);

    static protocore_tc_config cfg;
    cfg.pretrigger_samples = 4;
    cfg.posttrigger_samples = 4;
    cfg.sink = EMBED_NULL;
    cfg.ctx = EMBED_NULL;
    TraceCaptureV.cfg = &cfg;
    TraceCapture.begin(protocore_trace_capture_span());
    TEST_ASSERT_FALSE(TraceCaptureV.ok);

    TEST_ASSERT_FALSE(begin(0, 0, EMBED_NULL)); // no samples on either side of the trigger

    // The split's sum is what has to fit. Thus a legal half plus an illegal one is still refused.
    TEST_ASSERT_FALSE(begin(0, PROTOCORE_TC_MAX_WINDOW_SAMPLES + 1, EMBED_NULL));
    TEST_ASSERT_FALSE(begin(PROTOCORE_TC_MAX_WINDOW_SAMPLES, 1, EMBED_NULL));

    // An arm can use all of the static storage.
    TEST_ASSERT_TRUE(begin(PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2, PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2, EMBED_NULL));
}

// The assembler counts samples that arrive with nothing armed as dropped, and does not keep them. That holds before
// begin, and again after end. It drops a null block while armed by its length, and never reads it.
void test_samples_with_nothing_armed_are_counted_dropped(void)
{
    static const embed_u16 s[] = {1, 2, 3};
    TEST_ASSERT_EQUAL_UINT16(0, feed(s, 3));
    TEST_ASSERT_EQUAL_UINT32(3u, stats().samples_dropped);

    TEST_ASSERT_TRUE(begin(2, 2, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT16(0, feed(EMBED_NULL, 5));
    TEST_ASSERT_EQUAL_UINT32(5u, stats().samples_dropped);

    TraceCapture.end(protocore_trace_capture_span());
    TEST_ASSERT_EQUAL_UINT16(0, feed(s, 3));
    TEST_ASSERT_EQUAL_UINT32(8u, stats().samples_dropped);
    TEST_ASSERT_FALSE(trigger()); // and the assembler refuses a trigger with nothing armed
    TEST_ASSERT_FALSE(capturing());
}

// An arm clears the tallies and the pre-roll. Thus a capture carries nothing over from the previous one.
void test_arming_clears_the_previous_capture(void)
{
    static const embed_u16 s[] = {1, 2, 3};
    (void)feed(s, 3); // dropped, nothing armed
    TEST_ASSERT_EQUAL_UINT32(3u, stats().samples_dropped);

    TEST_ASSERT_TRUE(begin(2, 2, EMBED_NULL));
    protocore_tc_stats st = stats();
    TEST_ASSERT_EQUAL_UINT32(0u, st.samples_dropped);
    TEST_ASSERT_EQUAL_UINT32(0u, st.windows_completed);
    TEST_ASSERT_EQUAL_UINT32(0u, st.triggers_dropped);

    // The pre-roll starts empty. Thus a trigger straight after the arm reads zeros, and not stale samples.
    TEST_ASSERT_TRUE(trigger());
    static const embed_u16 after[] = {5, 6};
    (void)feed(after, 2);
    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_UINT16(0, g_samples[0][0]);
    TEST_ASSERT_EQUAL_UINT16(0, g_samples[0][1]);
}

// A trigger-only capture keeps no history. Thus its window holds only the samples after the trigger.
void test_a_capture_with_no_pre_roll_is_all_post_trigger(void)
{
    TEST_ASSERT_TRUE(begin(0, 3, EMBED_NULL));
    TEST_ASSERT_TRUE(trigger());

    static const embed_u16 after[] = {7, 8, 9};
    TEST_ASSERT_EQUAL_UINT16(3, feed(after, 3));

    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_UINT16(0, g_pre[0]);
    TEST_ASSERT_EQUAL_UINT16(3, g_n_samples[0]);
    TEST_ASSERT_EQUAL_UINT16(7, g_samples[0][0]);
    TEST_ASSERT_EQUAL_UINT16(8, g_samples[0][1]);
    TEST_ASSERT_EQUAL_UINT16(9, g_samples[0][2]);
}

// A capture that collects nothing after the trigger never completes. The window fires when the last post-trigger sample
// lands, and there is no such sample. It stays in flight, and the ring accepts the samples that still arrive.
void test_a_capture_with_no_post_trigger_never_completes(void)
{
    TEST_ASSERT_TRUE(begin(3, 0, EMBED_NULL));

    static const embed_u16 before[] = {1, 2, 3};
    (void)feed(before, 3);
    TEST_ASSERT_TRUE(trigger());
    TEST_ASSERT_TRUE(capturing());

    static const embed_u16 more[] = {4, 5};
    TEST_ASSERT_EQUAL_UINT16(2, feed(more, 2));
    TEST_ASSERT_TRUE(capturing());
    TEST_ASSERT_EQUAL_size_t(0u, g_windows);
}

// The sink gets back the opaque context of its arm, unchanged.
void test_the_sink_gets_the_context_it_was_armed_with(void)
{
    int marker = 0;
    TEST_ASSERT_TRUE(begin(0, 1, &marker));
    TEST_ASSERT_TRUE(trigger());

    static const embed_u16 after[] = {1};
    (void)feed(after, 1);
    TEST_ASSERT_EQUAL_size_t(1u, g_windows);
    TEST_ASSERT_EQUAL_PTR(&marker, g_ctx_seen);
}

// A stats read with nowhere to copy to writes nothing and does not follow the null; the tallies are
// still there for the next read.
void test_a_stats_read_with_no_destination_is_refused(void)
{
    static const embed_u16 s[] = {1, 2};
    (void)feed(s, 2); // nothing armed: two samples dropped

    TraceCaptureV.feed.stats = EMBED_NULL;
    TraceCapture.get_stats(protocore_trace_capture_span());
    TEST_ASSERT_EQUAL_UINT32(2u, stats().samples_dropped);
}
