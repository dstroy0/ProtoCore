// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host DMA driver: the silicon backend, implemented for the test build.
//
// mmgr/dma.c dispatches every transfer to the weak protocore_dma_hw_* hooks a real driver overrides.
// This is that driver. Defining them here strong makes the linker take these. Thus the dispatch arm
// the target takes is the arm that runs on the host, and not a second in-library engine the
// target never executes.
//
// Staging runs on mmgr/ring.h and not a private FIFO. A peripheral driver is exactly the
// caller that ring exists for. Thus if it cannot back one the fault is the ring's, and that shows up
// here instead of on silicon.
//
// Include from exactly one translation unit per test binary: the hook definitions are strong. Thus
// two includers would collide.
//
// The engine advances only in mmgr_praet_hw_poll(). Thus a test decides when a transfer completes and
// the completion callback runs where the ISR would put it.

#ifndef PROTOCORE_PROTOCORE_DMA_HOST_H
#define PROTOCORE_PROTOCORE_DMA_HOST_H

#include "protocore_config.h"

#include "memoria_anularis/memoria_anularis.h"
#include "memoria_operor/memoria_operor.h"
#include "memoriam_praetereo/memoriam_praetereo.h"

#if PROTOCORE_ENABLE_DMA

// What an event's direction and a channel's peripheral mean on this seam.
enum
{
    PROTOCORE_DMA_RX = 0,
    PROTOCORE_DMA_TX = 1,
};
enum
{
    PROTOCORE_DMA_UART = 0,
    PROTOCORE_DMA_I2C = 1,
    PROTOCORE_DMA_SPI = 2,
};

// Several buffers' worth. Thus one feed spans more than one transfer and exercises the ping-pong
// flip, and several submits accumulate before a capture. A ring capacity is a power of two, which
// is what makes the index a mask.
#define PROTOCORE_DMA_HOST_STAGE (PROTOCORE_DMA_BUF_SIZE * 4u)

EMBED_STATIC_ASSERT(MMGR_RING_POW2(PROTOCORE_DMA_HOST_STAGE),
                    "PROTOCORE_DMA_BUF_SIZE must be a power of two: the staging ring indexes with a mask");

typedef struct
{
    embed_u8 buf[PROTOCORE_DMA_HOST_STAGE];
    embed_atomic_usize head;
    embed_atomic_usize tail;
} PcDmaStage;

typedef struct
{
    embed_bool open;
    embed_u8 peripheral;
    embed_bool loopback;
    const PraetCallbackCfg *on_complete;

    PcDmaStage rx; ///< injected, waiting to complete as ingress
    PcDmaStage tx; ///< transmitted, waiting to be read back

    embed_u16 tx_pending;                    ///< submitted, not yet completed
    embed_u8 buf[2][PROTOCORE_DMA_BUF_SIZE]; ///< the ping-pong pair an ingress completion points at
    embed_u8 bank;                           ///< the half of the pair the next completion fills
    embed_u16 seq;
} PcDmaHostCh;

// One definition per name across every TU that includes this, kept by the linker: selectany on
// PE/COFF, weak on ELF.
#ifndef PROTOCORE_HOST_SHARED
#if defined(_WIN32)
#define PROTOCORE_HOST_SHARED __declspec(selectany)
#else
#define PROTOCORE_HOST_SHARED __attribute__((weak))
#endif
#endif

PROTOCORE_HOST_SHARED PcDmaHostCh g_protocore_dma[PROTOCORE_DMA_CHANNELS];

// A transfer that does not fit is refused whole and not truncated: a partial one would put
// bytes on the line no sender ever submitted. This is the ring's own lossless-backpressure rule.
static inline embed_bool protocore_dma_stage_put(PcDmaStage *s, const embed_u8 *src, embed_u16 n)
{
    const embed_word tail = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &s->tail);
    embed_word h = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &s->head);
    const embed_word room = (PROTOCORE_DMA_HOST_STAGE - 1u) - MMGR_RING_WRAP(h - tail, PROTOCORE_DMA_HOST_STAGE);
    if (src == EMBED_NULL || n == 0 || n > room)
    {
        return EMBED_FALSE;
    }
    for (embed_u16 i = 0; i < n; i++)
    {
        s->buf[h] = src[i];
        h = MMGR_RING_WRAP(h + 1u, PROTOCORE_DMA_HOST_STAGE);
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &s->head, .value = h);
    return EMBED_TRUE;
}

static inline embed_u16 protocore_dma_stage_get(PcDmaStage *s, embed_u8 *out, embed_u16 max)
{
    const embed_word h = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &s->head);
    embed_word t = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &s->tail);
    embed_u16 n = 0;
    while (n < max && t != h)
    {
        out[n] = s->buf[t];
        n++;
        t = MMGR_RING_WRAP(t + 1u, PROTOCORE_DMA_HOST_STAGE);
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &s->tail, .value = t);
    return n;
}

static inline void protocore_dma_host_complete(PcDmaHostCh *c, embed_u8 ch, embed_u8 direction, const embed_u8 *data,
                                               embed_u16 len)
{
    mmgr_praet_event ev;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&ev), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ev)));
    ev.data = data;
    ev.bytes = len;
    ev.sequence = c->seq;
    ev.channel = ch;
    ev.peripheral = c->peripheral;
    ev.direction = direction;
    c->seq = (embed_u16)(c->seq + 1u);
    c->on_complete->callback(&ev, c->on_complete->user);
}

// --- what a test drives it with ---------------------------------------------

/** @brief Inject @p len bytes as if they arrived on @p ch's RX line. */
static inline embed_bool protocore_dma_host_feed(embed_u8 ch, const embed_u8 *bytes, embed_u16 len)
{
    if (ch >= PROTOCORE_DMA_CHANNELS || !g_protocore_dma[ch].open)
    {
        return EMBED_FALSE;
    }
    return protocore_dma_stage_put(&g_protocore_dma[ch].rx, bytes, len);
}

/** @brief Read back up to @p max bytes @p ch transmitted. */
static inline embed_u16 protocore_dma_host_capture(embed_u8 ch, embed_u8 *out, embed_u16 max)
{
    if (ch >= PROTOCORE_DMA_CHANNELS || out == EMBED_NULL || !g_protocore_dma[ch].open)
    {
        return 0;
    }
    return protocore_dma_stage_get(&g_protocore_dma[ch].tx, out, max);
}

/** @brief Forget every channel. Thus one case cannot inherit another's staging. */
static inline void protocore_dma_host_reset(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_protocore_dma), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_protocore_dma)));
}

// --- the seam memoriam_praetereo.c dispatches to ----------------------------

// Declared here and defined once, in protocore_dma_host.c. They cannot be defined in this header:
// Unity's runner generator copies a suite's includes into unity_runner.c. Thus a header definition
// lands in two translation units and the link fails on all four. They also cannot be weak, because
// memoriam_praetereo.c's defaults already are and the two would tie instead of one winning. The
// declarations are memoriam_praetereo.h's own.
#ifdef PROTOCORE_DMA_HOST_IMPL
embed_bool mmgr_praet_hw_open(const PraetCfg *args)
{
    if (args == EMBED_NULL || args->channel >= PROTOCORE_DMA_CHANNELS || g_protocore_dma[args->channel].open)
    {
        return EMBED_FALSE;
    }
    PcDmaHostCh *c = &g_protocore_dma[args->channel];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (c), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*c)));
    c->peripheral = args->peripheral;
    c->loopback = args->loopback;
    c->on_complete = args->on_complete;
    c->open = EMBED_TRUE;
    return EMBED_TRUE;
}

embed_bool mmgr_praet_hw_tx_submit(const PraetTransferCfg *args)
{
    const embed_u8 ch = args->channel;
    if (ch >= PROTOCORE_DMA_CHANNELS || !g_protocore_dma[ch].open)
    {
        return EMBED_FALSE;
    }
    PcDmaHostCh *c = &g_protocore_dma[ch];
    // One transfer in flight per channel: a descriptor still loaded takes no second submit, and
    // the caller waits for the TX-complete event.
    if (c->tx_pending > 0)
    {
        return EMBED_FALSE;
    }
    if (!protocore_dma_stage_put(&c->tx, args->buf, args->bytes))
    {
        return EMBED_FALSE;
    }
    c->tx_pending = args->bytes;
    return EMBED_TRUE;
}

void mmgr_praet_hw_close(const PraetTransferCfg *args)
{
    if (args->channel < PROTOCORE_DMA_CHANNELS)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_protocore_dma[args->channel]), .val = (embed_u8)(0),
                   .bytes = (EMBED_SIZEOF(g_protocore_dma[args->channel])));
    }
}

void mmgr_praet_hw_poll(const PraetCfg *args)
{
    (void)args; // the simulated engine advances every open channel on one poll
    for (embed_u8 ch = 0; ch < PROTOCORE_DMA_CHANNELS; ch++)
    {
        PcDmaHostCh *c = &g_protocore_dma[ch];
        if (!c->open)
        {
            continue;
        }

        // Egress completes first. Thus a loopback channel's own bytes arrive as ingress in the same
        // poll, which is what a wired loopback does.
        if (c->tx_pending > 0)
        {
            embed_u16 n = c->tx_pending;
            c->tx_pending = 0;
            protocore_dma_host_complete(c, ch, PROTOCORE_DMA_TX, EMBED_NULL, n);
            if (c->loopback)
            {
                embed_u8 moved[PROTOCORE_DMA_HOST_STAGE];
                embed_u16 got = protocore_dma_stage_get(&c->tx, moved, n);
                (void)protocore_dma_stage_put(&c->rx, moved, got);
            }
        }

        // One transfer per poll. Thus a feed larger than the buffer flips through it. The completed
        // half stays intact while the engine fills the other, which is what the pair is for: the
        // callback reads its bytes after the next transfer has already been armed.
        embed_u16 n = protocore_dma_stage_get(&c->rx, c->buf[c->bank], PROTOCORE_DMA_BUF_SIZE);
        if (n > 0)
        {
            protocore_dma_host_complete(c, ch, PROTOCORE_DMA_RX, c->buf[c->bank], n);
            c->bank ^= 1u;
        }
    }
}
#endif // PROTOCORE_DMA_HOST_IMPL

#endif // PROTOCORE_ENABLE_DMA

#endif // PROTOCORE_PROTOCORE_DMA_HOST_H
