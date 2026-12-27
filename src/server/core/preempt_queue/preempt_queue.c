// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file preempt_queue.c
 * @brief Preempting work queues + high-priority processing tasks - implementation.
 *
 * One queue + one task per lane (PROTOCORE_PQ_LANE_COUNT lanes). The no-lane protocore_pq_* API lives in the
 * header and drives the USER lane. Internal lanes default to a higher priority than the user lane
 * so internal ingest preempts user work.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PREEMPT_QUEUE

#include "server/core/preempt_queue/preempt_queue.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

#include "config/platform/platform.h"

EMBED_BEGIN_DECLS

/**
 * @brief The lanes' compile-time storage: what each does with an item, and the queue behind it.
 *
 * Two owners and not one: the handler, its context and the high-water mark are the same on
 * every target, while the queue control block, its bytes, the handles and the run flag are the
 * backend's and are only nameable where its types are in scope.
 */
typedef struct
{
    protocore_pq_handler handler[(embed_word)PROTOCORE_PQ_LANE_COUNT];
    void *ctx[(embed_word)PROTOCORE_PQ_LANE_COUNT];
    embed_word high_water[(embed_word)PROTOCORE_PQ_LANE_COUNT]; // peak items queued at once (sizing aid)
} PqCtx;

typedef struct
{
    protocore_platform_queue_ctrl q_struct[(embed_word)PROTOCORE_PQ_LANE_COUNT];
    embed_u8 q_storage[(embed_word)PROTOCORE_PQ_LANE_COUNT][PROTOCORE_PQ_DEPTH * PROTOCORE_PQ_ITEM_SIZE];
    protocore_platform_queue q[(embed_word)PROTOCORE_PQ_LANE_COUNT];
    protocore_platform_task task[(embed_word)PROTOCORE_PQ_LANE_COUNT];
    volatile embed_bool run[(embed_word)PROTOCORE_PQ_LANE_COUNT];
} PqQueueCtx;

struct PreemptQueueStorage
{
    PqCtx pq;      ///< what each lane does with an item, and how deep it has ever been
    PqQueueCtx qq; ///< the platform queue and task backing each lane
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define PREEMPT_QUEUE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    PREEMPT_QUEUE_OFF_CTX + EMBED_SIZEOF(struct PreemptQueueStorage) <= PROTOCORE_PREEMPT_QUEUE_BORROW,
    "PROTOCORE_PREEMPT_QUEUE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define PREEMPT_QUEUE_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct PreemptQueueStorage *)(const void *)((w) + PREEMPT_QUEUE_OFF_CTX),             \
        default: (struct PreemptQueueStorage *)(void *)((w) + PREEMPT_QUEUE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span;                          ///< PROTOCORE_PREEMPT_QUEUE_BORROW persistent bytes
    embed_u8 *item[PROTOCORE_PQ_LANE_COUNT]; ///< the receive item of each lane, taken once by its first task
} PreemptQueueOwnCtx;
static PreemptQueueOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(preempt_queue_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PREEMPT_QUEUE_BORROW));
LocusCarcerum(preempt_queue_span_site, MMGR_MINIMUM_SECURITY(preempt_queue_span_cells));

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(preempt_queue_text_cells,
                       ((embed_word)PROTOCORE_PQ_LANE_COUNT * PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PQ_ITEM_SIZE)));
LocusCarcerum(preempt_queue_text_site, MMGR_MAXIMUM_SECURITY(preempt_queue_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_preempt_queue_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&preempt_queue_span_site.preempt_queue_span_cells,
                                                              PROTOCORE_PREEMPT_QUEUE_BORROW);
    }
    return s_own.span;
}

static const char *lane_name(protocore_pq_lane queue_lane)
{
    switch (queue_lane)
    {
    case PROTOCORE_PQ_LANE_DMA:
        return "protocore_pq_dma";
    case PROTOCORE_PQ_LANE_FORWARD:
        return "protocore_pq_fwd";
    case PROTOCORE_PQ_LANE_DEVICE:
        return "protocore_pq_dev";
    default:
        return "protocore_pq_user";
    }
}

static embed_bool lane_ok(protocore_pq_lane queue_lane)
{
    return (unsigned)queue_lane < (unsigned)PROTOCORE_PQ_LANE_COUNT;
}

// Default task priority per lane: internal lanes rank above the user lane (DMA highest),
// staying below the network stack's own tasks so networking is never starved.
static embed_u8 lane_priority(protocore_pq_lane queue_lane)
{
    switch (queue_lane)
    {
    case PROTOCORE_PQ_LANE_DMA:
        return (embed_u8)(PROTOCORE_PQ_INTERNAL_PRIORITY + 2);
    case PROTOCORE_PQ_LANE_FORWARD:
        return (embed_u8)(PROTOCORE_PQ_INTERNAL_PRIORITY + 1);
    case PROTOCORE_PQ_LANE_DEVICE:
        return (embed_u8)(PROTOCORE_PQ_INTERNAL_PRIORITY);
    case PROTOCORE_PQ_LANE_USER:
    default:
        return 5; // used only when a config passes priority 0; kept below the internal lanes
    }
}

static void note_depth(embed_u8 *work, protocore_pq_lane queue_lane, embed_word waiting)
{
    if (waiting > PREEMPT_QUEUE_CTX(work)->pq.high_water[(embed_word)queue_lane])
    {
        PREEMPT_QUEUE_CTX(work)->pq.high_water[(embed_word)queue_lane] = waiting;
    }
}

// The dedicated processing task for one lane (its id is the task parameter): block until
// an item lands (so a post preempts straight into here), then run the handler for each
// item in order. It blocks forever between items (zero idle wakeups).
static void pq_task(void *arg)
{
    protocore_pq_lane queue_lane = (protocore_pq_lane)((embed_address)arg);
    // The entry never returns. Thus this item is permanent: it comes from the persistent end, which no
    // reset or release walks. Each lane takes its item once, and a later task of the same lane uses it again. A
    // lane that cannot get one has nowhere to receive into and stops.
    if (s_own.item[(embed_word)queue_lane] == EMBED_NULL)
    {
        s_own.item[(embed_word)queue_lane] = (embed_u8 *)protocore_secure_persist_from(
            &preempt_queue_text_site.preempt_queue_text_cells, PROTOCORE_PQ_ITEM_SIZE);
    }
    embed_u8 *const item = s_own.item[(embed_word)queue_lane];
    if (item == EMBED_NULL)
    {
        return;
    }
    for (;;)
    {
        if (protocore_platform_queue_recv(
                PREEMPT_QUEUE_CTX(protocore_preempt_queue_span())->qq.q[(embed_word)queue_lane], item,
                PROTOCORE_PLATFORM_WAIT_FOREVER) == PROTOCORE_PLATFORM_OK &&
            PREEMPT_QUEUE_CTX(protocore_preempt_queue_span())->pq.handler[(embed_word)queue_lane])
        {
            PREEMPT_QUEUE_CTX(protocore_preempt_queue_span())
                ->pq.handler[(embed_word)queue_lane](
                    item, PREEMPT_QUEUE_CTX(protocore_preempt_queue_span())->pq.ctx[(embed_word)queue_lane]);
        }
    }
}

void protocore_preempt_queue_start(embed_u8 *work)
{
    const protocore_pq_lane queue_lane = PreemptQueueV.queue_lane;
    const protocore_pq_config *cfg = PreemptQueueV.cfg;

    PreemptQueueV.ok = EMBED_FALSE;
    if (!lane_ok(queue_lane) || PREEMPT_QUEUE_CTX(work)->qq.run[(embed_word)queue_lane] || !cfg || !cfg->handler)
    {
        return;
    }
    PREEMPT_QUEUE_CTX(work)->pq.handler[(embed_word)queue_lane] = cfg->handler;
    PREEMPT_QUEUE_CTX(work)->pq.ctx[(embed_word)queue_lane] = cfg->ctx;
    PREEMPT_QUEUE_CTX(work)->pq.high_water[(embed_word)queue_lane] = 0;
    if (!PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane])
    {
        PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane] = protocore_platform_queue_create(
            PROTOCORE_PQ_DEPTH, PROTOCORE_PQ_ITEM_SIZE, PREEMPT_QUEUE_CTX(work)->qq.q_storage[(embed_word)queue_lane],
            &PREEMPT_QUEUE_CTX(work)->qq.q_struct[(embed_word)queue_lane]);
    }
    if (!PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane])
    {
        return;
    }
    PREEMPT_QUEUE_CTX(work)->qq.run[(embed_word)queue_lane] = EMBED_TRUE;
    embed_u8 prio = cfg->priority ? cfg->priority : lane_priority(queue_lane);
    int core = cfg->core % PROTOCORE_PLATFORM_CORES;
    if (protocore_platform_task_start(pq_task, cfg->name ? cfg->name : lane_name(queue_lane), PROTOCORE_PQ_STACK,
                                      (void *)(embed_address)queue_lane, prio,
                                      &PREEMPT_QUEUE_CTX(work)->qq.task[(embed_word)queue_lane],
                                      core) != PROTOCORE_PLATFORM_PASS)
    {
        PREEMPT_QUEUE_CTX(work)->qq.run[(embed_word)queue_lane] = EMBED_FALSE;
        return;
    }
    PreemptQueueV.ok = EMBED_TRUE;
}

void protocore_preempt_queue_post(embed_u8 *work)
{
    const protocore_pq_lane queue_lane = PreemptQueueV.queue_lane;

    PreemptQueueV.ok = EMBED_FALSE;
    if (!lane_ok(queue_lane) || !PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane] || !PreemptQueueV.post_args.item)
    {
        return;
    }
    if (protocore_platform_queue_send(
            PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane], PreemptQueueV.post_args.item,
            (protocore_platform_ticks)PreemptQueueV.post_args.timeout_ticks) != PROTOCORE_PLATFORM_OK)
    {
        return;
    }
    note_depth(work, queue_lane,
               protocore_platform_queue_waiting(PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane]));
    PreemptQueueV.ok = EMBED_TRUE;
}

void protocore_preempt_queue_post_urgent(embed_u8 *work)
{
    const protocore_pq_lane queue_lane = PreemptQueueV.queue_lane;

    PreemptQueueV.ok = EMBED_FALSE;
    if (!lane_ok(queue_lane) || !PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane] || !PreemptQueueV.post_args.item)
    {
        return;
    }
    if (protocore_platform_queue_send_front(
            PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane], PreemptQueueV.post_args.item,
            (protocore_platform_ticks)PreemptQueueV.post_args.timeout_ticks) != PROTOCORE_PLATFORM_OK)
    {
        return;
    }
    note_depth(work, queue_lane,
               protocore_platform_queue_waiting(PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane]));
    PreemptQueueV.ok = EMBED_TRUE;
}

void protocore_preempt_queue_post_from_isr(embed_u8 *work)
{
    const protocore_pq_lane queue_lane = PreemptQueueV.queue_lane;

    PreemptQueueV.ok = EMBED_FALSE;
    if (!lane_ok(queue_lane) || !PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane] || !PreemptQueueV.post_args.item)
    {
        return;
    }
    protocore_platform_status woke = PROTOCORE_PLATFORM_FALSE;
    if (protocore_platform_queue_send_isr(PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane],
                                          PreemptQueueV.post_args.item, &woke) != PROTOCORE_PLATFORM_OK)
    {
        return;
    }
    note_depth(work, queue_lane,
               protocore_platform_queue_waiting_isr(PREEMPT_QUEUE_CTX(work)->qq.q[(embed_word)queue_lane]));
    protocore_platform_task_yield_from_isr(woke); // switch to the processing task now if it outranks us
    PreemptQueueV.ok = EMBED_TRUE;
}

void protocore_preempt_queue_drain(const embed_u8 *work)
{
    (void)work;
    // The lane's task drains it; a build whose task backend does not run the entry function
    // drains nothing. Thus a caller that relies on this must pump the lane itself.
}

void protocore_preempt_queue_stop(embed_u8 *work)
{
    const protocore_pq_lane queue_lane = PreemptQueueV.queue_lane;

    if (!lane_ok(queue_lane))
    {
        return;
    }
    PREEMPT_QUEUE_CTX(work)->qq.run[(embed_word)queue_lane] = EMBED_FALSE;
    if (PREEMPT_QUEUE_CTX(work)
            ->qq.task[(embed_word)queue_lane]) // the task blocks on the queue forever. Thus stop it directly
    {
        protocore_platform_task_stop(PREEMPT_QUEUE_CTX(work)->qq.task[(embed_word)queue_lane]);
        PREEMPT_QUEUE_CTX(work)->qq.task[(embed_word)queue_lane] = EMBED_NULL;
    }
}

void protocore_preempt_queue_running(embed_u8 *work)
{
    PreemptQueueV.ok =
        lane_ok(PreemptQueueV.queue_lane) && PREEMPT_QUEUE_CTX(work)->qq.run[(embed_word)PreemptQueueV.queue_lane];
}

void protocore_preempt_queue_high_water(embed_u8 *work)
{
    PreemptQueueV.n = lane_ok(PreemptQueueV.queue_lane)
                          ? PREEMPT_QUEUE_CTX(work)->pq.high_water[(embed_word)PreemptQueueV.queue_lane]
                          : 0;
}

void protocore_preempt_queue_priority(const embed_u8 *work)
{
    (void)work;
    PreemptQueueV.u8 = lane_priority(PreemptQueueV.queue_lane);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
PreemptQueueVars PreemptQueueV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PREEMPT_QUEUE
