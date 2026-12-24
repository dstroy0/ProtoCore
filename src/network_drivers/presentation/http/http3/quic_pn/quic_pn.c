// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_pn.c
 * @brief The packets of one QUIC packet number space. See quic_pn.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#include "network_drivers/presentation/http/http3/quic_pn/quic_pn.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

EMBED_BEGIN_DECLS

// The numbers that QuicPnRx keeps: the largest one, and 63 before it.
#define RX_WINDOW 64u

embed_bool protocore_quic_pn_duplicate(const uint8_t *work, const QuicPnRx *rx, uint64_t pn)
{
    (void)work;
    if (rx->seen == 0u || pn > rx->largest)
    {
        return EMBED_FALSE;
    }
    const uint64_t age = rx->largest - pn;
    return (embed_bool)(age >= RX_WINDOW || ((rx->seen >> age) & 1u) != 0u);
}

void protocore_quic_pn_came(const uint8_t *work, QuicPnRx *rx, uint64_t pn)
{
    (void)work;
    if (rx->seen == 0u || pn > rx->largest)
    {
        const uint64_t step = pn - rx->largest;
        // C does not define a shift by the width of the type. A step past the window leaves none of the old numbers.
        const uint64_t kept = step < RX_WINDOW ? rx->seen << step : 0u;
        rx->seen = kept | 1u;
        rx->largest = pn;
        return;
    }
    const uint64_t age = rx->largest - pn;
    if (age < RX_WINDOW)
    {
        rx->seen |= (uint64_t)1u << age;
    }
}

// True when the entry has a packet.
static embed_bool taken(const QuicPnSent *entry)
{
    return (embed_bool)((entry->has.streams | entry->has.control) != 0u);
}

static QuicPnContent join(QuicPnContent left, QuicPnContent right)
{
    return (QuicPnContent){.streams = left.streams | right.streams, .control = left.control | right.control};
}

embed_bool protocore_quic_pn_room(const uint8_t *work, const QuicPnTx *tx)
{
    (void)work;
    for (size_t i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        if (!taken(&tx->sent[i]))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

void protocore_quic_pn_sent(const uint8_t *work, QuicPnTx *tx, uint64_t pn, QuicPnContent has)
{
    (void)work;
    for (size_t i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        if (!taken(&tx->sent[i]))
        {
            tx->sent[i] = (QuicPnSent){.pn = pn, .has = has};
            return;
        }
    }
}

// True when the ACK frame acknowledges @p pn. QuicFrame.parse examined the ranges: each varint is there, and no range
// goes below zero (RFC 9000 sec 19.3.1).
static embed_bool in_ranges(const uint8_t *work, const QuicAckFrame *ack, uint64_t pn)
{
    uint64_t high = ack->largest;
    uint64_t low = high - ack->first_range;
    const uint8_t *at = ack->ranges;
    size_t left = ack->ranges_len;
    if (pn > high)
    {
        return EMBED_FALSE;
    }
    while (pn < low && left > 0u)
    {
        uint64_t gap = 0u;
        uint64_t length = 0u;
        size_t used = 0u;
        (void)QuicVarint.decode(work, at, left, &gap, &used);
        at += used;
        left -= used;
        (void)QuicVarint.decode(work, at, left, &length, &used);
        at += used;
        left -= used;
        high = low - gap - 2u;
        low = high - length;
    }
    return (embed_bool)(pn >= low && pn <= high);
}

QuicPnVerdict protocore_quic_pn_acked(const uint8_t *work, QuicPnTx *tx, const QuicAckFrame *ack)
{
    QuicPnVerdict verdict = {.progress = EMBED_FALSE};
    for (size_t i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        QuicPnSent *const entry = &tx->sent[i];
        if (!taken(entry))
        {
            continue;
        }
        if (in_ranges(work, ack, entry->pn))
        {
            verdict.progress = EMBED_TRUE;
            *entry = (QuicPnSent){.pn = 0u};
        }
        else if (ack->largest >= PROTOCORE_QUIC_PN_REORDER && entry->pn <= ack->largest - PROTOCORE_QUIC_PN_REORDER)
        {
            verdict.lost = join(verdict.lost, entry->has);
            *entry = (QuicPnSent){.pn = 0u};
        }
    }
    return verdict;
}

QuicPnContent protocore_quic_pn_waiting(const uint8_t *work, const QuicPnTx *tx)
{
    (void)work;
    QuicPnContent all = {.streams = 0u, .control = 0u};
    for (size_t i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        all = join(all, tx->sent[i].has);
    }
    return all;
}

QuicPnContent protocore_quic_pn_lose(const uint8_t *work, QuicPnTx *tx)
{
    const QuicPnContent all = protocore_quic_pn_waiting(work, tx);
    *tx = (QuicPnTx){.sent = {{.pn = 0u}}};
    return all;
}

void protocore_quic_pn_forget(const uint8_t *work, QuicPnTx *tx, QuicPnContent has)
{
    (void)work;
    for (size_t i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        tx->sent[i].has.streams &= ~has.streams;
        tx->sent[i].has.control &= ~has.control;
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3
