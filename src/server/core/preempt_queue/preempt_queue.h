// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file preempt_queue.h
 * @brief User-configurable preempting work queues + high-priority processing tasks
 *        (PROTOCORE_ENABLE_PREEMPT_QUEUE) - the v5 real-time ingest primitive.
 *
 * Fixed-capacity queues, each feeding one dedicated, core-pinned task. A producer posts
 * a fixed-size item. The scheduler **preempts** the lower-priority producer the instant
 * the item lands so it is processed immediately instead of on the next tick. Producers
 * post from a task (back or front, with a wait timeout) or from an ISR (interrupt-safe,
 * with an immediate context-switch request). Each processing task pops items in order
 * and hands each to a user handler.
 *
 * **Named lanes.** There are several queues, addressed by @ref protocore_pq_lane "protocore_pq_lane":
 *   - `PROTOCORE_PQ_LANE_USER` - the single lane exposed to the application. The no-lane
 *     `protocore_pq_*` API drives it. Lowest priority.
 *   - `PROTOCORE_PQ_LANE_DMA` / `_FORWARD` / `_DEVICE` - internal lanes for the library's own
 *     real-time work (DMA peripheral transfers, interface forwarding, device access).
 *     They run **above** the user lane (base `PROTOCORE_PQ_INTERNAL_PRIORITY`, DMA highest),
 *     so internal ingest always preempts user work. And below the network stack's own
 *     tasks so networking is never starved.
 *
 * This is the single normalized pipe for "hardware event -> process now": a DMA-complete
 * / GPIO / bus ISR posts a descriptor onto its lane, the lane's task drains it. Zero-heap
 * queue storage (static, compile-time PROTOCORE_PQ_DEPTH x PROTOCORE_PQ_ITEM_SIZE per lane; a
 * task's stack is created only when its lane starts. Thus unused lanes cost only their queue
 * storage), fail-closed on a full queue, no hot-path locks - so latency stays bounded.
 *
 * A build with no task backend posts into the same fixed per-lane ring, and
 * protocore_pq_drain[_lane]() runs the handler over what is queued. Thus the logic is
 * host-testable and behaves identically to the device's draining task.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PREEMPT_QUEUE_H
#define PROTOCORE_PREEMPT_QUEUE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PREEMPT_QUEUE

EMBED_BEGIN_DECLS

/**
 * @brief The preempting lanes, ordered by role. The USER lane is exposed to the
 *        application; the internal lanes run at a higher priority (DMA highest) so
 *        internal ingest preempts user work.
 */
EMBED_ENUM_BYTE(protocore_pq_lane,
                PROTOCORE_PQ_LANE_USER = 0, ///< exposed to the app (no-lane API); lowest priority
                PROTOCORE_PQ_LANE_DMA,      ///< internal: DMA peripheral transfers (highest)
                PROTOCORE_PQ_LANE_FORWARD,  ///< internal: interface forwarding
                PROTOCORE_PQ_LANE_DEVICE,   ///< internal: device access
                PROTOCORE_PQ_LANE_COUNT);

/**
 * @brief Handler a lane's processing task invokes for each dequeued item.
 * @param item pointer to PROTOCORE_PQ_ITEM_SIZE bytes (the posted item).
 * @param ctx  the opaque pointer passed to protocore_pq_start[_lane]().
 */
typedef void (*protocore_pq_handler)(const void *item, void *ctx);

/**
 * @brief What a lane does with an item, and where it ranks.
 *
 * The priority is the QoS: it is what makes a post preempt lower-ranked work instead of waiting
 * for it. Thus it belongs to the lane and not to whichever task happens to drain it.
 */
typedef struct
{
    protocore_pq_handler handler; ///< Called once per dequeued item (required).
    void *ctx;                    ///< Opaque, forwarded to @ref handler.
    embed_u8 priority;            ///< Lane priority; 0 = the lane's default (internal ranks above user).
    embed_u8 core;                ///< Core to pin the lane's worker to; ignored where there is one.
    const char *name;             ///< Lane name (debug); may be EMBED_NULL.
} protocore_pq_config;

/** @brief What one post carries, and how long it may wait for room. */
typedef struct
{
    const void *item;        ///< PROTOCORE_PQ_ITEM_SIZE bytes to copy onto the lane
    embed_u32 timeout_ticks; ///< how long a post may block; 0 returns at once when the lane is full
} PqPostArgs;

/**
 * @brief The preempting work queues.
 *
 * A caller names the lane, sets the members a call takes, invokes it through ::PreemptQueue, and
 * reads the outcome off the same handle. The queue storage and the tasks are internal.
 *
 * @var PreemptQueueVars::queue_lane
 *                                       the lane every call names
 * @var PreemptQueueVars::cfg
 *                                       what starting a lane installs
 * @var PreemptQueueVars::post_args
 *                                       what a post carries
 * @var PreemptQueueVars::ok
 *                                       a call's true/false outcome
 * @var PreemptQueueVars::n
 *                                       the peak depth a high-water read reports
 * @var PreemptQueueVars::u8
 *                                       the priority a lookup reports
 * @var PreemptQueueNs::post_from_isr
 *                                     post from an ISR, then hand the CPU to the lane if it outranks us
 * @var PreemptQueueNs::post_urgent
 *                                     post to the front of the lane, ahead of what is already queued
 * @var PreemptQueueNs::high_water
 *                                     the most items ever queued at once, as a sizing aid
 * @var PreemptQueueNs::priority
 *                                     the lane's default task priority
 * @var PreemptQueueNs::running
 *                                     the lane's task is up
 * @var PreemptQueueNs::start
 *                                     create the queue and spawn the lane's task
 * @var PreemptQueueNs::post
 *                                     post to the back of the lane
 * @var PreemptQueueNs::drain
 *                                     run the handler over what is queued, where no task does it
 * @var PreemptQueueNs::stop
 *                                     stop the lane's task
 */
typedef struct
{
    protocore_pq_lane queue_lane;
    const protocore_pq_config *cfg;
    PqPostArgs post_args;
    embed_bool ok;
    embed_word n;
    embed_u8 u8;
} PreemptQueueVars;

/** @brief The operands and the outcome. */
extern PreemptQueueVars PreemptQueueV;

/** @brief The entries. */
typedef struct
{
    void (*const post_from_isr)(embed_u8 *work);
    void (*const post_urgent)(embed_u8 *work);
    void (*const high_water)(embed_u8 *work);
    void (*const priority)(const embed_u8 *work);
    void (*const running)(embed_u8 *work);
    void (*const start)(embed_u8 *work);
    void (*const post)(embed_u8 *work);
    void (*const drain)(const embed_u8 *work);
    void (*const stop)(embed_u8 *work);
} PreemptQueueNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PreemptQueueV, or a region of the borrow at a fixed offset.
void protocore_preempt_queue_post_from_isr(embed_u8 *work);
void protocore_preempt_queue_post_urgent(embed_u8 *work);
void protocore_preempt_queue_high_water(embed_u8 *work);
void protocore_preempt_queue_priority(const embed_u8 *work);
void protocore_preempt_queue_running(embed_u8 *work);
void protocore_preempt_queue_start(embed_u8 *work);
void protocore_preempt_queue_post(embed_u8 *work);
void protocore_preempt_queue_drain(const embed_u8 *work);
void protocore_preempt_queue_stop(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `PreemptQueue.post_from_isr(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const PreemptQueueNs PreemptQueue __attribute__((unused)) = {
    .post_from_isr = protocore_preempt_queue_post_from_isr,
    .post_urgent = protocore_preempt_queue_post_urgent,
    .high_water = protocore_preempt_queue_high_water,
    .priority = protocore_preempt_queue_priority,
    .running = protocore_preempt_queue_running,
    .start = protocore_preempt_queue_start,
    .post = protocore_preempt_queue_post,
    .drain = protocore_preempt_queue_drain,
    .stop = protocore_preempt_queue_stop,
};

/**
 * @brief The PROTOCORE_PREEMPT_QUEUE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_preempt_queue_span(void);

// --- User-lane API (drives PROTOCORE_PQ_LANE_USER) --------------------------------------------

/** @brief Start the USER lane. */
EMBED_INLINE embed_bool protocore_pq_start(const protocore_pq_config *cfg)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueueV.cfg = cfg;
    PreemptQueue.start(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}
/** @brief Post to the back of the USER lane. */
EMBED_INLINE embed_bool protocore_pq_post(const void *item, embed_u32 timeout_ticks)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueueV.post_args.item = item;
    PreemptQueueV.post_args.timeout_ticks = timeout_ticks;
    PreemptQueue.post(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}
/** @brief Post to the front of the USER lane (urgent). */
EMBED_INLINE embed_bool protocore_pq_post_urgent(const void *item, embed_u32 timeout_ticks)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueueV.post_args.item = item;
    PreemptQueueV.post_args.timeout_ticks = timeout_ticks;
    PreemptQueue.post_urgent(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}
/** @brief Post to the USER lane from an ISR. */
EMBED_INLINE embed_bool protocore_pq_post_from_isr(const void *item)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueueV.post_args.item = item;
    PreemptQueue.post_from_isr(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}
/** @brief Drain the USER lane (host / inline drive). */
EMBED_INLINE void protocore_pq_drain(void)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueue.drain(protocore_preempt_queue_span());
}
/** @brief Stop the USER lane's task. */
EMBED_INLINE void protocore_pq_stop(void)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueue.stop(protocore_preempt_queue_span());
}
/** @brief True while the USER lane's task is running. */
EMBED_INLINE embed_bool protocore_pq_running(void)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueue.running(protocore_preempt_queue_span());
    return PreemptQueueV.ok;
}
/** @brief Peak items ever queued on the USER lane. */
EMBED_INLINE embed_word protocore_pq_high_water(void)
{
    PreemptQueueV.queue_lane = PROTOCORE_PQ_LANE_USER;
    PreemptQueue.high_water(protocore_preempt_queue_span());
    return PreemptQueueV.n;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PREEMPT_QUEUE

#endif // PROTOCORE_PREEMPT_QUEUE_H
