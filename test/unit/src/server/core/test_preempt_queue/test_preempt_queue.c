// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the preempting work queues (server/core/preempt_queue.h) and the DMA ingest that
// feeds them (mmgr/dma.h).
//
// No standard governs a work queue. Thus every expectation here is a PROPERTY of what the two modules
// publish, stated as such: a lane is FIFO, an urgent post goes ahead of what is queued, a full lane
// refuses instead of blocking, lanes do not see each other's items, and the internal lanes outrank
// the user lane. The DMA half is driven through the host driver. Thus the completion callback runs
// where the ISR would.
//
// test_a_dma_completion_is_processed_off_the_interrupt is the load-bearing case: the whole reason
// this pipe exists is that a DMA-complete callback runs in interrupt context. So it must do nothing
// but hand the bytes over, and the work must happen in the lane's task. If the handler ran inside
// the callback the module would be an interrupt-context work queue, which is the failure it exists
// to prevent.
//
// The env sizes PROTOCORE_PQ_DEPTH 4, PROTOCORE_PQ_ITEM_SIZE 16, PROTOCORE_DMA_BUF_SIZE 8,
// PROTOCORE_DMA_CHANNELS 2.

#include "memoriam_praetereo/memoriam_praetereo.h"
#include "server/core/preempt_queue/preempt_queue.h"
// The host DMA driver defines the mmgr_praet_hw_* hooks with external linkage. Thus it belongs to
// exactly one translation unit. Unity's runner generator copies every line matching "#include" at
// the start of a line into the runner. The space after the '#' keeps this one out of that copy and
// out of a duplicate-definition link error.
#include "memoria_operor/memoria_operor.h"
#include "protocore_dma_host.h"

#include <unity.h>

// What a producer puts on a lane. A DMA completion runs in ISR context and the ping-pong buffer it
// points at is refilled a transfer or two later. Thus the item carries the bytes and not the
// pointer.
typedef struct
{
    embed_u32 v;                           // plain payload, and the completion sequence on a DMA item
    embed_u16 len;                         // bytes the transfer moved
    embed_u8 channel;                      // the channel it completed on
    embed_u8 dir;                          // the event's direction
    embed_u8 data[PROTOCORE_DMA_BUF_SIZE]; // RX: the completed buffer's bytes; TX: zero
} PqItem;
_Static_assert(EMBED_SIZEOF(PqItem) == PROTOCORE_PQ_ITEM_SIZE, "a lane item carries one DMA completion whole");

#define SEEN_MAX 64

static PqItem g_user[SEEN_MAX];
static embed_word g_user_n;
static PqItem g_dma[SEEN_MAX];
static embed_word g_dma_n;

static void on_user(const void *item, void *ctx)
{
    (void)ctx;
    if (g_user_n < SEEN_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&g_user[g_user_n++]), .src = (item), .bytes = (EMBED_SIZEOF(PqItem)));
    }
}

static void on_dma(const void *item, void *ctx)
{
    (void)ctx;
    if (g_dma_n < SEEN_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&g_dma[g_dma_n++]), .src = (item), .bytes = (EMBED_SIZEOF(PqItem)));
    }
}

// --- the calls, each as one helper -------------------------------------------------------------

static embed_bool lane_start(protocore_pq_lane lane, const protocore_pq_config *cfg)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueueV.cfg = cfg;
    PreemptQueue.start(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}

static embed_bool lane_post(protocore_pq_lane lane, const void *item)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueueV.post_args.item = item;
    PreemptQueueV.post_args.timeout_ticks = 0;
    PreemptQueue.post(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}

static embed_bool lane_post_urgent(protocore_pq_lane lane, const void *item)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueueV.post_args.item = item;
    PreemptQueueV.post_args.timeout_ticks = 0;
    PreemptQueue.post_urgent(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}

static embed_bool lane_post_isr(protocore_pq_lane lane, const void *item)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueueV.post_args.item = item;
    PreemptQueue.post_from_isr(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}

static embed_bool lane_running(protocore_pq_lane lane)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueue.running(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}

static embed_word lane_high_water(protocore_pq_lane lane)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueue.high_water(protocore_preempt_queue_span());
    return PreemptQueueV.n;
}

static embed_u8 lane_rank(protocore_pq_lane lane)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueue.priority(protocore_preempt_queue_span());
    return PreemptQueueV.u8;
}

static void lane_stop(protocore_pq_lane lane)
{
    PreemptQueueV.queue_lane = lane;
    PreemptQueue.stop(protocore_preempt_queue_span());
}

// The host has no scheduler. Thus a lane's task runs when this says so: the entry drains its own
// queue and unwinds when the queue reports empty. Naming the task is what keeps one lane's drain
// from touching another's.
static void pump(const char *lane_task)
{
    (void)protocore_platform_host_task_run_named(lane_task);
}

static PqItem item_u32(embed_u32 v)
{
    PqItem it;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&it), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(it)));
    it.v = v;
    return it;
}

static embed_bool post_user(embed_u32 v)
{
    PqItem it = item_u32(v);
    return protocore_pq_post(&it, 0);
}

// --- the DMA channel that feeds the DMA lane ---------------------------------------------------

static embed_word g_isr_posted;
static embed_word g_isr_dropped;

// Where the ISR runs on silicon: copy the completed bytes out of the ping-pong buffer and hand them
// to the DMA lane. Thus the work happens in the lane's task instead of in the interrupt.
static void on_dma_complete(const mmgr_praet_event *ev, void *ctx)
{
    (void)ctx;
    PqItem it;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&it), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(it)));
    it.v = ev->sequence;
    it.len = ev->bytes;
    it.channel = ev->channel;
    it.dir = (embed_u8)ev->direction;
    if (ev->direction == PROTOCORE_DMA_RX && ev->data != EMBED_NULL)
    {
        embed_u16 n = ev->bytes;
        if (n > (embed_u16)EMBED_SIZEOF(it.data))
        {
            n = (embed_u16)EMBED_SIZEOF(it.data);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (it.data), .src = (ev->data), .bytes = (n));
    }
    if (lane_post_isr(PROTOCORE_PQ_LANE_DMA, &it))
    {
        g_isr_posted++;
    }
    else
    {
        g_isr_dropped++;
    }
}

static void open_dma_lane(embed_u8 ch, embed_bool loopback)
{
    protocore_pq_config lane;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&lane), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(lane)));
    lane.handler = on_dma;
    TEST_ASSERT_TRUE(lane_start(PROTOCORE_PQ_LANE_DMA, &lane));

    static const PraetCallbackCfg complete = {.callback = on_dma_complete, .user = EMBED_NULL};
    TEST_ASSERT_TRUE(EMBED_CALL(praet.open, PraetCfg, .channel = ch, .peripheral = PROTOCORE_DMA_UART,
                                .loopback = loopback, .on_complete = &complete));
}

void setUp(void)
{
    g_user_n = 0;
    g_dma_n = 0;
    g_isr_posted = 0;
    g_isr_dropped = 0;
    for (int l = 0; l < (int)PROTOCORE_PQ_LANE_COUNT; l++)
    {
        lane_stop((protocore_pq_lane)l);
    }
    queue_stage_reset(); // a lane's queue outlives its stop. Thus no case inherits another's backlog
    protocore_dma_host_reset();

    protocore_pq_config cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cfg)));
    cfg.handler = on_user;
    cfg.priority = 5;
    cfg.core = 1;
    cfg.name = "test_pq";
    TEST_ASSERT_TRUE(protocore_pq_start(&cfg));
}

void tearDown(void)
{
    for (int l = 0; l < (int)PROTOCORE_PQ_LANE_COUNT; l++)
    {
        lane_stop((protocore_pq_lane)l);
    }
}

// Items come out in the order they went in. Thus a stream posted from one producer keeps its
// sequence.
void test_a_lane_is_fifo(void)
{
    TEST_ASSERT_TRUE(post_user(10));
    TEST_ASSERT_TRUE(post_user(20));
    TEST_ASSERT_TRUE(post_user(30));
    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t(3u, g_user_n);
    TEST_ASSERT_EQUAL_UINT32(10u, g_user[0].v);
    TEST_ASSERT_EQUAL_UINT32(20u, g_user[1].v);
    TEST_ASSERT_EQUAL_UINT32(30u, g_user[2].v);
}

// An urgent post is processed before everything already queued, which is what makes it urgent.
void test_an_urgent_post_goes_to_the_front(void)
{
    TEST_ASSERT_TRUE(post_user(1));
    TEST_ASSERT_TRUE(post_user(2));
    PqItem u = item_u32(99);
    TEST_ASSERT_TRUE(protocore_pq_post_urgent(&u, 0));
    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t(3u, g_user_n);
    TEST_ASSERT_EQUAL_UINT32(99u, g_user[0].v);
    TEST_ASSERT_EQUAL_UINT32(1u, g_user[1].v);
    TEST_ASSERT_EQUAL_UINT32(2u, g_user[2].v);
}

// The lane holds PROTOCORE_PQ_DEPTH items. The one past that is refused and not waited on. Thus a
// producer's latency stays bounded whatever the consumer is doing, and nothing already queued is
// displaced.
void test_a_full_lane_refuses_rather_than_blocks(void)
{
    for (embed_u32 i = 0; i < PROTOCORE_PQ_DEPTH; i++)
    {
        TEST_ASSERT_TRUE(post_user(i));
    }
    TEST_ASSERT_FALSE(post_user(999));
    PqItem u = item_u32(998);
    TEST_ASSERT_FALSE(protocore_pq_post_urgent(&u, 0)); // urgency does not evict a queued item
    TEST_ASSERT_FALSE(protocore_pq_post_from_isr(&u));

    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, g_user_n);
    for (embed_u32 i = 0; i < PROTOCORE_PQ_DEPTH; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(i, g_user[i].v);
    }
}

// The high-water mark is a sizing aid. Thus it records the peak and keeps it after the lane drains.
void test_the_high_water_mark_is_the_peak(void)
{
    TEST_ASSERT_TRUE(post_user(1));
    TEST_ASSERT_TRUE(post_user(2));
    TEST_ASSERT_TRUE(post_user(3));
    TEST_ASSERT_EQUAL_size_t(3u, lane_high_water(PROTOCORE_PQ_LANE_USER));
    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t(3u, lane_high_water(PROTOCORE_PQ_LANE_USER));   // the peak outlives the drain
    TEST_ASSERT_EQUAL_size_t(0u, lane_high_water(PROTOCORE_PQ_LANE_DEVICE)); // an untouched lane has none
}

// A drained lane is reusable: the ring wraps and not filling up permanently.
void test_a_drained_lane_is_reusable(void)
{
    for (embed_u32 i = 0; i < PROTOCORE_PQ_DEPTH; i++)
    {
        TEST_ASSERT_TRUE(post_user(i));
    }
    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, g_user_n);
    g_user_n = 0;
    pump("test_pq"); // nothing queued: no handler call
    TEST_ASSERT_EQUAL_size_t(0u, g_user_n);
    for (embed_u32 i = 0; i < PROTOCORE_PQ_DEPTH; i++)
    {
        TEST_ASSERT_TRUE(post_user(100u + i));
    }
    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, g_user_n);
    TEST_ASSERT_EQUAL_UINT32(100u, g_user[0].v);
}

// Each lane owns its own queue and handler. Thus draining one leaves the other's items where they
// are.
void test_lanes_are_isolated(void)
{
    protocore_pq_config dma;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&dma), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(dma)));
    dma.handler = on_dma;
    TEST_ASSERT_TRUE(lane_start(PROTOCORE_PQ_LANE_DMA, &dma));

    PqItem u = item_u32(11);
    PqItem d = item_u32(22);
    TEST_ASSERT_TRUE(protocore_pq_post(&u, 0));
    TEST_ASSERT_TRUE(lane_post(PROTOCORE_PQ_LANE_DMA, &d));

    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t(0u, g_user_n);
    TEST_ASSERT_EQUAL_size_t(1u, g_dma_n);
    TEST_ASSERT_EQUAL_UINT32(22u, g_dma[0].v);

    pump("test_pq");
    TEST_ASSERT_EQUAL_size_t(1u, g_user_n);
    TEST_ASSERT_EQUAL_UINT32(11u, g_user[0].v);
}

// Internal ingest must preempt application work. Thus the internal lanes rank above the user lane and
// DMA ranks above the rest of them.
void test_internal_lanes_outrank_the_user_lane(void)
{
    TEST_ASSERT_GREATER_THAN_UINT8(lane_rank(PROTOCORE_PQ_LANE_FORWARD), lane_rank(PROTOCORE_PQ_LANE_DMA));
    TEST_ASSERT_GREATER_THAN_UINT8(lane_rank(PROTOCORE_PQ_LANE_DEVICE), lane_rank(PROTOCORE_PQ_LANE_FORWARD));
    TEST_ASSERT_GREATER_THAN_UINT8(lane_rank(PROTOCORE_PQ_LANE_USER), lane_rank(PROTOCORE_PQ_LANE_DEVICE));
}

// A lane with no handler has nothing to do with an item. Thus it does not start. And starting one
// that is already up changes nothing.
void test_start_requires_a_handler_and_is_idempotent(void)
{
    protocore_pq_stop();
    TEST_ASSERT_FALSE(protocore_pq_running());
    TEST_ASSERT_FALSE(protocore_pq_start(EMBED_NULL));

    protocore_pq_config no_handler;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&no_handler), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(no_handler)));
    TEST_ASSERT_FALSE(protocore_pq_start(&no_handler));
    TEST_ASSERT_FALSE(protocore_pq_running());

    protocore_pq_config ok;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&ok), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ok)));
    ok.handler = on_user;
    TEST_ASSERT_TRUE(protocore_pq_start(&ok));
    TEST_ASSERT_TRUE(protocore_pq_running());
    TEST_ASSERT_FALSE(protocore_pq_start(&ok)); // already up
    TEST_ASSERT_TRUE(protocore_pq_running());
}

// Stopping one lane leaves the others running.
void test_stop_is_per_lane(void)
{
    protocore_pq_config dma;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&dma), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(dma)));
    dma.handler = on_dma;
    TEST_ASSERT_TRUE(lane_start(PROTOCORE_PQ_LANE_DMA, &dma));
    TEST_ASSERT_TRUE(lane_running(PROTOCORE_PQ_LANE_DMA));
    TEST_ASSERT_TRUE(lane_running(PROTOCORE_PQ_LANE_USER));

    lane_stop(PROTOCORE_PQ_LANE_DMA);
    TEST_ASSERT_FALSE(lane_running(PROTOCORE_PQ_LANE_DMA));
    TEST_ASSERT_TRUE(lane_running(PROTOCORE_PQ_LANE_USER));
}

// A lane that was never started owns no queue. Thus a post has nowhere to land and every entry point
// says so and not dropping it silently.
void test_a_lane_that_never_started_refuses_every_post(void)
{
    PqItem v = item_u32(42);
    TEST_ASSERT_FALSE(lane_running(PROTOCORE_PQ_LANE_FORWARD));
    TEST_ASSERT_FALSE(lane_post(PROTOCORE_PQ_LANE_FORWARD, &v));
    TEST_ASSERT_FALSE(lane_post_urgent(PROTOCORE_PQ_LANE_FORWARD, &v));
    TEST_ASSERT_FALSE(lane_post_isr(PROTOCORE_PQ_LANE_FORWARD, &v));
    pump("protocore_pq_fwd");
    TEST_ASSERT_EQUAL_size_t(0u, g_user_n);
    TEST_ASSERT_EQUAL_size_t(0u, g_dma_n);
}

// A lane id outside the table, and an item that is not there, are refused on every entry point
// and not indexing past the lane array.
void test_a_lane_out_of_range_and_a_null_item_fail_closed(void)
{
    const protocore_pq_lane bad = (protocore_pq_lane)PROTOCORE_PQ_LANE_COUNT;
    protocore_pq_config cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cfg)));
    cfg.handler = on_dma;
    PqItem v = item_u32(1);

    TEST_ASSERT_FALSE(lane_start(bad, &cfg));
    TEST_ASSERT_FALSE(lane_post(bad, &v));
    TEST_ASSERT_FALSE(lane_post_urgent(bad, &v));
    TEST_ASSERT_FALSE(lane_post_isr(bad, &v));
    TEST_ASSERT_FALSE(lane_running(bad));
    TEST_ASSERT_EQUAL_size_t(0u, lane_high_water(bad));
    lane_stop(bad); // no state to change, and nothing to index

    TEST_ASSERT_FALSE(protocore_pq_post(EMBED_NULL, 0));
    TEST_ASSERT_FALSE(protocore_pq_post_urgent(EMBED_NULL, 0));
    TEST_ASSERT_FALSE(protocore_pq_post_from_isr(EMBED_NULL));
}

// The completion callback runs where the interrupt would. It only hands the bytes over: the
// handler runs later, in the lane's task, with the payload it was given.
void test_a_dma_completion_is_processed_off_the_interrupt(void)
{
    open_dma_lane(0, EMBED_FALSE);
    const embed_u8 rx[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    TEST_ASSERT_TRUE(protocore_dma_host_feed(0, rx, (embed_u16)EMBED_SIZEOF(rx)));

    EMBED_CALL(praet.poll, PraetCfg, .channel = 0u); // the transfer completes and the callback posts, in ISR context
    TEST_ASSERT_EQUAL_size_t(1u, g_isr_posted);
    TEST_ASSERT_EQUAL_size_t(0u, g_dma_n); // the callback itself did no work

    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t(1u, g_dma_n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DMA_RX, g_dma[0].dir);
    TEST_ASSERT_EQUAL_UINT8(0, g_dma[0].channel);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(rx), g_dma[0].len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(rx, g_dma[0].data, EMBED_SIZEOF(rx));
    TEST_ASSERT_EQUAL_size_t(0u, g_user_n); // and the user lane never saw it
}

// Two buffers' worth in one feed: the engine completes one transfer per poll and flips banks. Thus
// each completion reaches the lane carrying its own bytes, in the order they arrived.
void test_ping_pong_completions_reach_the_lane_in_order(void)
{
    open_dma_lane(1, EMBED_FALSE);
    embed_u8 rx[PROTOCORE_DMA_BUF_SIZE * 2];
    for (embed_word i = 0; i < EMBED_SIZEOF(rx); i++)
    {
        rx[i] = (embed_u8)(0x10 + i);
    }
    TEST_ASSERT_TRUE(protocore_dma_host_feed(1, rx, (embed_u16)EMBED_SIZEOF(rx)));
    EMBED_CALL(praet.poll, PraetCfg, .channel = 0u);
    EMBED_CALL(praet.poll, PraetCfg, .channel = 0u);
    TEST_ASSERT_EQUAL_size_t(2u, g_isr_posted);

    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t(2u, g_dma_n);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_DMA_BUF_SIZE, g_dma[0].len);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_DMA_BUF_SIZE, g_dma[1].len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(rx, g_dma[0].data, PROTOCORE_DMA_BUF_SIZE);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(rx + PROTOCORE_DMA_BUF_SIZE, g_dma[1].data, PROTOCORE_DMA_BUF_SIZE);
    TEST_ASSERT_EQUAL_UINT32(g_dma[0].v + 1u, g_dma[1].v); // consecutive completions
}

// An egress completion says the buffer is free. Thus it carries a length and no bytes.
void test_a_tx_completion_carries_no_bytes(void)
{
    open_dma_lane(0, EMBED_FALSE);
    const embed_u8 tx[3] = {1, 2, 3};
    TEST_ASSERT_TRUE(
        EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = 0, .buf = tx, .bytes = (embed_u16)EMBED_SIZEOF(tx)));
    EMBED_CALL(praet.poll, PraetCfg, .channel = 0u);
    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t(1u, g_dma_n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DMA_TX, g_dma[0].dir);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(tx), g_dma[0].len);

    embed_u8 back[PROTOCORE_DMA_BUF_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (back), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(back)));
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(tx), protocore_dma_host_capture(0, back, (embed_u16)EMBED_SIZEOF(back)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tx, back, EMBED_SIZEOF(tx));
}

// A loopback channel's egress arrives as its own ingress. Thus one submit puts two completions on the
// lane: the TX that freed the buffer, then the RX carrying the same bytes back.
void test_loopback_round_trips_through_the_lane(void)
{
    open_dma_lane(1, EMBED_TRUE);
    const embed_u8 tx[4] = {0xA0, 0xA1, 0xA2, 0xA3};
    TEST_ASSERT_TRUE(
        EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = 1, .buf = tx, .bytes = (embed_u16)EMBED_SIZEOF(tx)));
    EMBED_CALL(praet.poll, PraetCfg, .channel = 0u);
    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t(2u, g_dma_n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DMA_TX, g_dma[0].dir);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DMA_RX, g_dma[1].dir);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(tx), g_dma[1].len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tx, g_dma[1].data, EMBED_SIZEOF(tx));
}

// A completion past the lane's depth has nowhere to go, and the callback is in an interrupt. Thus its
// post fails there instead of waiting for room.
void test_a_full_lane_drops_the_completion_in_the_isr(void)
{
    open_dma_lane(0, EMBED_FALSE);
    embed_u8 rx[PROTOCORE_DMA_BUF_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (rx), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(rx)));
    for (embed_u32 i = 0; i < PROTOCORE_PQ_DEPTH + 1u; i++)
    {
        TEST_ASSERT_TRUE(protocore_dma_host_feed(0, rx, (embed_u16)EMBED_SIZEOF(rx)));
        EMBED_CALL(praet.poll, PraetCfg, .channel = 0u);
    }
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, g_isr_posted);
    TEST_ASSERT_EQUAL_size_t(1u, g_isr_dropped);

    pump("protocore_pq_dma");
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, g_dma_n);
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_PQ_DEPTH, lane_high_water(PROTOCORE_PQ_LANE_DMA));
}

// Each lane with no name of its own gets a name that says what the lane is for.
void test_each_lane_has_a_name(void)
{
    static const struct
    {
        protocore_pq_lane lane;
        const char *name;
    } LANES[] = {{PROTOCORE_PQ_LANE_DMA, "protocore_pq_dma"},
                 {PROTOCORE_PQ_LANE_FORWARD, "protocore_pq_fwd"},
                 {PROTOCORE_PQ_LANE_DEVICE, "protocore_pq_dev"},
                 {PROTOCORE_PQ_LANE_USER, "protocore_pq_user"}};
    const protocore_pq_config cfg = {.handler = on_user};
    for (embed_word at = 0u; at < EMBED_SIZEOF(LANES) / EMBED_SIZEOF(LANES[0]); at++)
    {
        lane_stop(LANES[at].lane);
        TEST_ASSERT_TRUE(lane_start(LANES[at].lane, &cfg));
        const PqItem item = item_u32(1u + (embed_u32)at); // Explicit cast: a small count
        TEST_ASSERT_TRUE(lane_post(LANES[at].lane, &item));
        pump(LANES[at].name);
        TEST_ASSERT_EQUAL_UINT(at + 1u, g_user_n);
        TEST_ASSERT_EQUAL_UINT32(at + 1u, g_user[at].v);
    }
}

// A kernel with no room for the queue or for the task starts no lane. The next start gets both.
void test_a_start_with_no_room_starts_no_lane(void)
{
    static EMBED_ALIGN(16) embed_u8 fresh[PROTOCORE_PREEMPT_QUEUE_BORROW];
    const protocore_pq_config cfg = {.handler = on_user};
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_FORWARD;
    PreemptQueueV.cfg = &cfg;
    mock_queue_create_fail_once();
    PreemptQueue.start(fresh);
    TEST_ASSERT_FALSE(PreemptQueueV.ok);
    PreemptQueue.running(fresh);
    TEST_ASSERT_FALSE(PreemptQueueV.ok);
    mock_task_start_fail_once();
    PreemptQueue.start(fresh);
    TEST_ASSERT_FALSE(PreemptQueueV.ok);
    PreemptQueue.running(fresh);
    TEST_ASSERT_FALSE(PreemptQueueV.ok);
    PreemptQueue.start(fresh);
    TEST_ASSERT_TRUE(PreemptQueueV.ok);
    PreemptQueue.stop(fresh);
}

// A drain takes nothing: only the task of the lane consumes the items.
void test_a_drain_leaves_the_items_to_the_task(void)
{
    TEST_ASSERT_TRUE(post_user(7u));
    PreemptQueue.drain(protocore_preempt_queue_span());
    TEST_ASSERT_EQUAL_UINT(0u, g_user_n);
    pump("test_pq");
    TEST_ASSERT_EQUAL_UINT(1u, g_user_n);
}
