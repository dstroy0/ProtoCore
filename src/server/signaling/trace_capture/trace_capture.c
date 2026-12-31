// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file trace_capture.c
 * @brief Pre/post-trigger sample-window assembler - implementation.
 *
 * All state is one static instance (internal linkage) - zero heap, fixed capacity
 * PROTOCORE_TC_MAX_WINDOW_SAMPLES. The pre-trigger ring is sized to the *configured*
 * pretrigger_samples (<= the compile-time max) and indexed with a running write cursor;
 * protocore_tc_trigger() reads it out oldest-first into the front of the window buffer. No
 * dynamic memory, no locks: feed() and trigger() are each a single bounded pass with no
 * blocking. Thus both are safe to call from an ISR (a DMA-complete callback and a GPIO
 * trigger ISR respectively).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TRACE_CAPTURE

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/signaling/trace_capture/trace_capture.h"

#include "server/clock/clock.h" // protocore_cycles()
                                // memset

EMBED_BEGIN_DECLS

/**
 * @brief The capture's compile-time storage: the pre-roll ring, the assembled window, and the
 *        cursors over both.
 */
struct TraceCaptureStorage
{
    embed_u16 pre_ring[PROTOCORE_TC_MAX_WINDOW_SAMPLES];
    embed_u16 window[PROTOCORE_TC_MAX_WINDOW_SAMPLES];
    protocore_tc_sink_fn sink;
    void *ctx;
    embed_u16 pretrigger_samples;
    embed_u16 posttrigger_samples;
    embed_u16 pre_head;   // next pre_ring write index [0, pretrigger_samples)
    embed_u16 post_count; // post-trigger samples collected since a trigger [0, posttrigger_samples]
    embed_u32 trace_id;
    embed_u32 trigger_cycles;
    protocore_tc_stats stats;
    embed_bool capturing;
    embed_bool configured;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define TRACE_CAPTURE_OFF_CTX 0u
// The two rings have the size of PROTOCORE_TC_MAX_WINDOW_SAMPLES. Thus the span takes the size of the context.
#ifndef PROTOCORE_TRACE_CAPTURE_BORROW
#define PROTOCORE_TRACE_CAPTURE_BORROW (TRACE_CAPTURE_OFF_CTX + EMBED_SIZEOF(struct TraceCaptureStorage))
#endif
EMBED_STATIC_ASSERT(TRACE_CAPTURE_OFF_CTX + EMBED_SIZEOF(struct TraceCaptureStorage) <= PROTOCORE_TRACE_CAPTURE_BORROW,
                    "PROTOCORE_TRACE_CAPTURE_BORROW of this build is short of the module context");

// The region, at its offset in the caller's borrow.
#define TRACE_CAPTURE_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TraceCaptureStorage *)(const void *)((w) + TRACE_CAPTURE_OFF_CTX),             \
        default: (struct TraceCaptureStorage *)(void *)((w) + TRACE_CAPTURE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_TRACE_CAPTURE_BORROW persistent bytes
} TraceCaptureOwnCtx;
static TraceCaptureOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
ParsMemoriaeInternae(trace_capture_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TRACE_CAPTURE_BORROW));
LocusCarcerum(trace_capture_span_site, MMGR_MINIMUM_SECURITY(trace_capture_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_trace_capture_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&trace_capture_span_site.trace_capture_span_cells,
                                                                PROTOCORE_TRACE_CAPTURE_BORROW);
    }
    return s_own.borrow;
}

static void ring_push(embed_u8 *work, embed_u16 sample)
{
    if (TRACE_CAPTURE_CTX(work)->pretrigger_samples == 0)
    {
        return; // no pre-roll configured - nothing to keep
    }
    TRACE_CAPTURE_CTX(work)->pre_ring[TRACE_CAPTURE_CTX(work)->pre_head] = sample;
    TRACE_CAPTURE_CTX(work)->pre_head++;
    if (TRACE_CAPTURE_CTX(work)->pre_head >= TRACE_CAPTURE_CTX(work)->pretrigger_samples)
    {
        TRACE_CAPTURE_CTX(work)->pre_head = 0;
    }
}

void protocore_trace_capture_begin(embed_u8 *work)
{
    const protocore_tc_config *cfg = TraceCaptureV.cfg;

    TraceCaptureV.ok = EMBED_FALSE;
    if (!cfg || !cfg->sink)
    {
        return;
    }
    if (cfg->pretrigger_samples == 0 && cfg->posttrigger_samples == 0)
    {
        return;
    }
    embed_u32 total = (embed_u32)cfg->pretrigger_samples + (embed_u32)cfg->posttrigger_samples;
    if (total > PROTOCORE_TC_MAX_WINDOW_SAMPLES)
    {
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = TRACE_CAPTURE_CTX(work), .val = 0,
               .bytes = EMBED_SIZEOF(*TRACE_CAPTURE_CTX(work)));
    TRACE_CAPTURE_CTX(work)->sink = cfg->sink;
    TRACE_CAPTURE_CTX(work)->ctx = cfg->ctx;
    TRACE_CAPTURE_CTX(work)->pretrigger_samples = cfg->pretrigger_samples;
    TRACE_CAPTURE_CTX(work)->posttrigger_samples = cfg->posttrigger_samples;
    TRACE_CAPTURE_CTX(work)->configured = EMBED_TRUE;
    TraceCaptureV.ok = EMBED_TRUE;
}

void protocore_trace_capture_feed_in(embed_u8 *work)
{
    const embed_u16 *samples = TraceCaptureV.feed.samples;
    const embed_u16 n = TraceCaptureV.feed.n;

    if (!TRACE_CAPTURE_CTX(work)->configured || !samples)
    {
        TRACE_CAPTURE_CTX(work)->stats.samples_dropped += n;
        TraceCaptureV.accepted = 0;
        return;
    }
    for (embed_u16 i = 0; i < n; i++)
    {
        embed_u16 s = samples[i];
        ring_push(work, s);
        if (TRACE_CAPTURE_CTX(work)->capturing &&
            TRACE_CAPTURE_CTX(work)->post_count < TRACE_CAPTURE_CTX(work)->posttrigger_samples)
        {
            TRACE_CAPTURE_CTX(work)
                ->window[TRACE_CAPTURE_CTX(work)->pretrigger_samples + TRACE_CAPTURE_CTX(work)->post_count] = s;
            TRACE_CAPTURE_CTX(work)->post_count++;
            if (TRACE_CAPTURE_CTX(work)->post_count == TRACE_CAPTURE_CTX(work)->posttrigger_samples)
            {
                protocore_tc_window win;
                win.samples = TRACE_CAPTURE_CTX(work)->window;
                win.n_samples = (embed_u16)(TRACE_CAPTURE_CTX(work)->pretrigger_samples +
                                            TRACE_CAPTURE_CTX(work)->posttrigger_samples);
                win.pretrigger_samples = TRACE_CAPTURE_CTX(work)->pretrigger_samples;
                win.trace_id = TRACE_CAPTURE_CTX(work)->trace_id++;
                Clock.cycles(Clock.internal);
                win.assembly_cycles = Clock.cyc - TRACE_CAPTURE_CTX(work)->trigger_cycles; // wrap-safe unsigned delta
                TRACE_CAPTURE_CTX(work)->capturing = EMBED_FALSE;
                TRACE_CAPTURE_CTX(work)->stats.windows_completed++;
                TRACE_CAPTURE_CTX(work)->sink(&win, TRACE_CAPTURE_CTX(work)->ctx);
            }
        }
    }
    TraceCaptureV.accepted = n;
}

void protocore_trace_capture_trigger(embed_u8 *work)
{
    TraceCaptureV.ok = EMBED_FALSE;
    if (!TRACE_CAPTURE_CTX(work)->configured)
    {
        return;
    }
    if (TRACE_CAPTURE_CTX(work)->capturing)
    {
        TRACE_CAPTURE_CTX(work)->stats.triggers_dropped++;
        return;
    }
    for (embed_u16 i = 0; i < TRACE_CAPTURE_CTX(work)->pretrigger_samples; i++)
    {
        TRACE_CAPTURE_CTX(work)->window[i] =
            TRACE_CAPTURE_CTX(work)
                ->pre_ring[(TRACE_CAPTURE_CTX(work)->pre_head + i) % TRACE_CAPTURE_CTX(work)->pretrigger_samples];
    }
    TRACE_CAPTURE_CTX(work)->post_count = 0;
    TRACE_CAPTURE_CTX(work)->capturing = EMBED_TRUE;
    Clock.cycles(Clock.internal);
    TRACE_CAPTURE_CTX(work)->trigger_cycles = Clock.cyc;
    TraceCaptureV.ok = EMBED_TRUE;
}

void protocore_trace_capture_get_stats(embed_u8 *work)
{
    if (TraceCaptureV.feed.stats)
    {
        *TraceCaptureV.feed.stats = TRACE_CAPTURE_CTX(work)->stats;
    }
}

void protocore_trace_capture_capturing(embed_u8 *work)
{
    TraceCaptureV.ok = TRACE_CAPTURE_CTX(work)->configured && TRACE_CAPTURE_CTX(work)->capturing;
}

void protocore_trace_capture_end(embed_u8 *work)
{
    TRACE_CAPTURE_CTX(work)->configured = EMBED_FALSE;
    TRACE_CAPTURE_CTX(work)->capturing = EMBED_FALSE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TraceCaptureVars TraceCaptureV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TRACE_CAPTURE
