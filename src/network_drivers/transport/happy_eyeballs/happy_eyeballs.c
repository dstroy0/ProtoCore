// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file happy_eyeballs.c
 * @brief Dual-stack destination selection + Happy Eyeballs fallback (see happy_eyeballs.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HAPPY_EYEBALLS

#include "network_drivers/transport/happy_eyeballs/happy_eyeballs.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "shared/ip/ip.h"

EMBED_BEGIN_DECLS

/**
 * @brief The one address a preference step reads.
 *
 * The sort asks for the preference of a key that it holds, and of the element in the compare. Thus
 * the operand is different on each call, and a step cannot read it off the args of the namespace. It
 * goes here. This is the only parameter of every private step.
 */
typedef struct
{
    const protocore_ip *ip; ///< the address a preference step scores
} HappyEyeballsCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HAPPY_EYEBALLS_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    HAPPY_EYEBALLS_OFF_CTX + EMBED_SIZEOF(HappyEyeballsCtx) <= PROTOCORE_HAPPY_EYEBALLS_BORROW,
    "PROTOCORE_HAPPY_EYEBALLS_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    HAPPY_EYEBALLS_OFF_CTX % EMBED_ALIGNOF(HappyEyeballsCtx) == 0,
    "HAPPY_EYEBALLS_OFF_CTX is not a multiple of alignof(HappyEyeballsCtx) - HAPPY_EYEBALLS_CTX() would "
    "return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define HAPPY_EYEBALLS_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const HappyEyeballsCtx *)(const void *)((w) + HAPPY_EYEBALLS_OFF_CTX),                      \
        default: (HappyEyeballsCtx *)(void *)((w) + HAPPY_EYEBALLS_OFF_CTX))

// Effective family for interleave: an IPv4-mapped IPv6 address counts as IPv4.
static embed_bool eff_is_v6(embed_u8 *work)
{
    return HAPPY_EYEBALLS_CTX(work)->ip->family == PROTOCORE_IP_V6 &&
           !protocore_ip_is_v4_mapped(HAPPY_EYEBALLS_CTX(work)->ip);
}

static int scope_rank(embed_u8 *work)
{
    IpV.args.ip = HAPPY_EYEBALLS_CTX(work)->ip;
    Ip.classify(work);
    switch (IpV.scope)
    {
    case PROTOCORE_IP_SCOPE_GLOBAL:
        return 5;
    case PROTOCORE_IP_SCOPE_PRIVATE:
        return 4;
    case PROTOCORE_IP_SCOPE_LINK_LOCAL:
        return 3;
    case PROTOCORE_IP_SCOPE_LOOPBACK:
        return 2;
    case PROTOCORE_IP_SCOPE_MULTICAST:
        return 1;
    default:
        return 0; // unspecified
    }
}

// The score of the address staged on the context. Scope dominates; within a scope a native IPv6
// outranks IPv4 (RFC 6724 default policy).
static int pref_of(embed_u8 *work)
{
    if (!HAPPY_EYEBALLS_CTX(work)->ip || HAPPY_EYEBALLS_CTX(work)->ip->family == PROTOCORE_IP_NONE)
    {
        return -1;
    }
    return scope_rank(work) * 2 + (eff_is_v6(work) ? 1 : 0);
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_HAPPY_EYEBALLS_BORROW persistent bytes
} HappyEyeballsOwnCtx;
static HappyEyeballsOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(happy_eyeballs_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HAPPY_EYEBALLS_BORROW));
LocusCarcerum(happy_eyeballs_span_site, MMGR_MINIMUM_SECURITY(happy_eyeballs_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_happy_eyeballs_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&happy_eyeballs_span_site.happy_eyeballs_span_cells,
                                                                PROTOCORE_HAPPY_EYEBALLS_BORROW);
    }
    return s_own.borrow;
}

void protocore_happy_eyeballs_pref(embed_u8 *work)
{
    const protocore_ip *ip = HappyEyeballsV.pref_args.ip;

    HAPPY_EYEBALLS_CTX(work)->ip = ip;
    HappyEyeballsV.n = pref_of(work);
}

void protocore_happy_eyeballs_order(embed_u8 *work)
{
    protocore_ip *list = HappyEyeballsV.order_args.list;
    embed_word n = HappyEyeballsV.order_args.n;

    if (!list || n < 2)
    {
        return;
    }

    // Stable insertion sort by preference (descending). The comparison stages its operand and then
    // scores it. Thus neither score sits in the loop's own condition.
    for (embed_word i = 1; i < n; i++)
    {
        protocore_ip key = list[i];
        HAPPY_EYEBALLS_CTX(work)->ip = &key;
        int kp = pref_of(work);
        embed_word j = i;
        while (j > 0)
        {
            HAPPY_EYEBALLS_CTX(work)->ip = &list[j - 1];
            if (pref_of(work) >= kp)
            {
                break;
            }
            list[j] = list[j - 1];
            j--;
        }
        list[j] = key;
    }

    if (n > PROTOCORE_HE_MAX)
    {
        return; // too large to interleave in the fixed scratch; sorted order stands.
    }

    // RFC 8305 sec 4: interleave families so successive attempts alternate v6/v4. Preserve the
    // preference order within each family; start with the family of the top-preference address.
    protocore_ip out[PROTOCORE_HE_MAX];
    embed_word o = 0;
    embed_word iv6 = 0;
    embed_word iv4 = 0;
    // Collect indices per family in preference order.
    embed_word v6[PROTOCORE_HE_MAX];
    embed_word v4[PROTOCORE_HE_MAX];
    embed_word nv6 = 0;
    embed_word nv4 = 0;
    for (embed_word i = 0; i < n; i++)
    {
        HAPPY_EYEBALLS_CTX(work)->ip = &list[i];
        if (eff_is_v6(work))
        {
            v6[nv6++] = i;
        }
        else
        {
            v4[nv4++] = i;
        }
    }
    HAPPY_EYEBALLS_CTX(work)->ip = &list[0];
    embed_bool take_v6 = eff_is_v6(work); // whichever family the best address belongs to goes first
    while (iv6 < nv6 || iv4 < nv4)
    {
        if (take_v6 && iv6 < nv6)
        {
            out[o++] = list[v6[iv6++]];
        }
        else if (!take_v6 && iv4 < nv4)
        {
            out[o++] = list[v4[iv4++]];
        }
        else if (iv6 < nv6) // the preferred family has no more addresses; drain the other
        {
            out[o++] = list[v6[iv6++]];
        }
        else
        {
            out[o++] = list[v4[iv4++]];
        }
        take_v6 = !take_v6;
    }
    for (embed_word i = 0; i < n; i++)
    {
        list[i] = out[i];
    }
}

void protocore_happy_eyeballs_attempt_due(const embed_u8 *work)
{
    (void)work;
    embed_u32 last_start_ms = HappyEyeballsV.attempt_due_args.last_start_ms;
    embed_u32 now_ms = HappyEyeballsV.attempt_due_args.now_ms;
    embed_u32 attempt_delay_ms = HappyEyeballsV.attempt_due_args.attempt_delay_ms;

    embed_u32 elapsed = now_ms - last_start_ms; // wrap-safe modular subtraction
    HappyEyeballsV.ok = elapsed >= attempt_delay_ms;
}

/** @brief The operands and the outcome. */
HappyEyeballsVars HappyEyeballsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HAPPY_EYEBALLS
