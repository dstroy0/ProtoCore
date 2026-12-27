// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file netadapt.c
 * @brief Network adaptation decision core (see netadapt.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NETADAPT

#include "server/net/netadapt/netadapt.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_netadapt_window(const embed_u8 *work)
{
    (void)work;
    const embed_word free_heap = NetadaptV.window_args.free_heap;
    const embed_word reserve = NetadaptV.window_args.reserve;
    const embed_u32 min_win = NetadaptV.window_args.min_win;
    const embed_u32 max_win = NetadaptV.window_args.max_win;

    const embed_u32 ceil_win = max_win < min_win ? min_win : max_win;
    if (free_heap <= reserve)
    {
        NetadaptV.u32 = min_win;
        return; // no spare heap: stay at the floor
    }

    // A quarter of the heap above the reserve - leaves headroom for TX buffers, TLS, app state. The quarter is a count
    // of memory, and so it is a word. The window is 32 bits, and so it takes the quarter after the ceiling bounds it.
    const embed_word quarter = (free_heap - reserve) / 4u;
    if (quarter > ceil_win)
    {
        NetadaptV.u32 = ceil_win;
        return;
    }
    // Explicit cast narrows the quarter, which the test above holds at or under a 32-bit ceiling
    const embed_u32 win = (embed_u32)quarter;
    NetadaptV.u32 = win < min_win ? min_win : win;
}

void protocore_netadapt_dhcp_fallback(const embed_u8 *work)
{
    (void)work;
    embed_u32 elapsed_ms = NetadaptV.dhcp_fallback_args.elapsed_ms;
    embed_u32 attempts = NetadaptV.dhcp_fallback_args.attempts;
    embed_u32 timeout_ms = NetadaptV.dhcp_fallback_args.timeout_ms;
    embed_u32 max_attempts = NetadaptV.dhcp_fallback_args.max_attempts;

    if (elapsed_ms >= timeout_ms)
    {
        NetadaptV.ok = EMBED_TRUE;
        return;
    }
    if (max_attempts > 0 && attempts >= max_attempts)
    {
        NetadaptV.ok = EMBED_TRUE;
        return;
    }
    NetadaptV.ok = EMBED_FALSE;
}

/** @brief The operands and the outcome. */
NetadaptVars NetadaptV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NETADAPT
