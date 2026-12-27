// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the preempting work queue (services/system/preempt_queue), the v5
// real-time ingest primitive: a producer posts a fixed-size item onto a fixed-capacity, zero-heap
// lane and a dedicated, core-pinned task drains it. This bench times the PRODUCER hot path - the
// three post entry points (back / urgent-to-front / ISR-style) plus the pure per-lane priority
// lookup the scheduler uses. Every op here is in-memory FreeRTOS queue work. There is NO hardware,
// bus, or socket involved. Thus nothing is stubbed - the real production code path runs.
//
// To keep the fixed PROTOCORE_PQ_DEPTH=4 lane from saturating (which would collapse every post into the
// fail-closed early-return), a high-priority sink task drains the lane concurrently on the OTHER
// core (core 0) while this bench task posts from core 1 - the "hardware event -> process now" shape
// the service exists for. Draining on device is done by that task; PreemptQueue.drain() is a no-op
// here (host-only). Thus we never call it. Items are 4-byte u32s, matching PROTOCORE_PQ_ITEM_SIZE=4 and the
// known-good payloads in test/test_preempt_queue/test_preempt_queue.cpp.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/preempt_queue -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/preempt_queue/preempt_queue.h"

// High-priority sink: pulls each posted item off the lane and touches it so the compiler cannot
// elide the drain. Runs on core 0 (see task setup) while the bench posts from core 1.
static volatile embed_u32 g_drained = 0;
static void pq_drain_handler(const void *item, void *ctx)
{
    (void)ctx;
    embed_u32 v;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&v), .src = (item), .bytes = (EMBED_SIZEOF(v)));
    g_drained += v;
}

static embed_u8 preempt_queue_work[16]; // the borrow of an entry that has no state

void dbench_run(void)
{
    // Start the USER lane: creates its fixed-capacity queue and a dedicated draining task pinned to
    // core 0 (the opposite core from this bench task, which xTaskCreatePinnedToCore pinned to core 1),
    // at max priority so posts are consumed promptly instead of piling up against the depth-4 ring.
    protocore_pq_config cfg = {};
    cfg.handler = pq_drain_handler;
    cfg.ctx = EMBED_NULL;
    cfg.priority = 24; // ceiling (configMAX_PRIORITIES-1); high enough to drain between posts
    cfg.core = 0;      // drain on the other core so this task's CCOUNT measures the post side
    cfg.name = "pq_sink";
    protocore_pq_start(&cfg);

    embed_u32 item = 0xDEADBEEF; // one 4-byte item == PROTOCORE_PQ_ITEM_SIZE

    for (;;)
    {
        DBENCH_BANNER("preempt_queue");
        volatile embed_u32 sink = 0;  // count accepted posts; keeps the calls live
        volatile embed_u32 psink = 0; // accumulate priorities; keeps the pure lookup live

        // Back-post (normal ingest): guard + xQueueSendToBack(copy 4B) + high-water note.
        DBENCH_OP("protocore_pq_post back", 20000, sink += protocore_pq_post(&item, 0) ? 1u : 0u);
        // Front-post (urgent-to-front ingest): xQueueSendToFront so it jumps ahead of queued work.
        DBENCH_OP("protocore_pq_post_urgent front", 20000, sink += protocore_pq_post_urgent(&item, 0) ? 1u : 0u);
        // ISR-style post: xQueueSendToBackFromISR + a (no-op cross-core) yield request.
        DBENCH_OP("protocore_pq_post_from_isr", 20000, sink += protocore_pq_post_from_isr(&item) ? 1u : 0u);
        // Pure scheduler math: the per-lane default priority switch (no queue touched).
        PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_DMA;
        DBENCH_OP("PreemptQueue.priority", 200000,
                  (PreemptQueue.priority(preempt_queue_work), psink += PreemptQueueV.u8));
        PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;

        (void)sink;
        (void)psink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("preempt_queue")
