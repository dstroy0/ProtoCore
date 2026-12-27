// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wearlevel.c
 * @brief Flash wear-leveling slot selector core (see wearlevel.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WEARLEVEL

#include "server/storage/wearlevel/wearlevel.h"

EMBED_BEGIN_DECLS

void protocore_wearlevel_pick(const embed_u8 *work)
{
    (void)work;
    const embed_u32 *counts = WearlevelV.args.counts;
    const embed_word n = WearlevelV.args.n;

    WearlevelV.n_out = 0;
    if (!counts || n == 0)
    {
        return;
    }
    embed_word best = 0;
    embed_u32 lowest = counts[0];
    for (embed_word i = 1; i < n; i++)
    {
        if (counts[i] < lowest) // strict <. Thus ties keep the lowest index
        {
            lowest = counts[i];
            best = i;
        }
    }
    WearlevelV.n_out = best;
}

void protocore_wearlevel_mark(const embed_u8 *work)
{
    (void)work;
    embed_u32 *counts = WearlevelV.args.counts_rw;
    const embed_word idx = WearlevelV.args.idx;

    if (!counts || idx >= WearlevelV.args.n)
    {
        return;
    }
    if (counts[idx] != 0xFFFFFFFFu) // saturate: never wrap a wear count back to 0
    {
        counts[idx]++;
    }
}

void protocore_wearlevel_imbalance(const embed_u8 *work)
{
    (void)work;
    const embed_u32 *counts = WearlevelV.args.counts;
    const embed_word n = WearlevelV.args.n;

    WearlevelV.spread = 0;
    if (!counts || n == 0)
    {
        return;
    }
    embed_u32 lo = counts[0];
    embed_u32 hi = counts[0];
    for (embed_word i = 1; i < n; i++)
    {
        if (counts[i] < lo)
        {
            lo = counts[i];
        }
        if (counts[i] > hi)
        {
            hi = counts[i];
        }
    }
    WearlevelV.spread = hi - lo;
}

/** @brief The operands and the outcome. */
WearlevelVars WearlevelV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEARLEVEL
