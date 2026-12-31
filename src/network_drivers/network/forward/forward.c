// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file forward.c
 * @brief Layer 3 (Network) - the interface forwarding plane, implementation.
 *
 * RFC 1812 sec 5.2 "FORWARDING WALK-THROUGH", run over opaque bytes. The plane matches a frame
 * against the access list (sec 5.3.9), then the policy routes. It then matches the controls on
 * forwarding (sec 5.3.11) for every registered interface other than the interface of arrival. A
 * DENY control wins, a matching ALLOW forwards, and no match blocks. Each forward passes a fixed
 * one-second rate window (sec 5.3.6) before the send of layer 1 takes the bytes. Static tables, no heap.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FORWARD

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/network/forward/forward.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "server/clock/clock.h" // Clock.millis: the one time source the rate cap reads

EMBED_BEGIN_DECLS

// One control on forwarding: a (src, dst) pair, its verdict, and its rate window. RFC 1812 sec 5.3.11.
typedef struct
{
    embed_u32 window_start; // ms at the start of the current rate window
    embed_u16 rate_cap;     // frames per second (0 = uncapped)
    embed_u16 count;        // frames forwarded in the current window
    embed_u8 src;
    embed_u8 dst;
    protocore_fwd_action action;
    embed_bool used;
} rule;

// One access-list entry: a source interface and a masked byte pattern. RFC 1812 sec 5.3.9.
typedef struct
{
    embed_u8 pattern[PROTOCORE_FWD_ACL_PATLEN];
    embed_u8 pattern_mask[PROTOCORE_FWD_ACL_PATLEN];
    embed_u16 offset;
    embed_u8 src;    // source interface, or PROTOCORE_FWD_IF_ANY
    embed_u8 patlen; // 0 = match any content
    protocore_fwd_action action;
    embed_bool used;
} acl_entry;

// One policy route: the same masked byte pattern, bound to one next hop. RFC 1812 sec 5.2.4.3.
typedef struct
{
    embed_u32 window_start; // ms at the start of the current rate window
    embed_u8 pattern[PROTOCORE_FWD_ACL_PATLEN];
    embed_u8 pattern_mask[PROTOCORE_FWD_ACL_PATLEN];
    embed_u16 offset;
    embed_u16 rate_cap; // Frames per second to the next hop (0 = no cap).
    embed_u16 count;    // Frames routed in the current window.
    embed_u8 src;       // Source interface, or PROTOCORE_FWD_IF_ANY.
    embed_u8 patlen;    // 0 = match any content.
    embed_u8 egress;    // the interface a matched frame leaves on
    embed_bool used;
} route;

/**
 * @brief The plane's compile-time storage: every table it keeps, and the counters over them.
 *
 * All of it BSS. The interfaces are not here: an interface is a physical thing and layer 1 owns
 * that registry, which the fan-out reads.
 */
struct ForwardStorage
{
    rule rules[PROTOCORE_FWD_MAX_RULES];    ///< the controls on forwarding
    acl_entry acl[PROTOCORE_FWD_MAX_ACL];   ///< the access list, first match decides
    route routes[PROTOCORE_FWD_MAX_ROUTES]; ///< the policy routes, first match decides
    protocore_fwd_action acl_default;       ///< what a frame matching no access-list entry takes
#if PROTOCORE_FWD_INSPECT
    protocore_fwd_inspect_fn inspector; ///< the ingress inspection hook; EMBED_NULL leaves it off
    void *inspect_ctx;                  ///< handed back to the hook unread
#endif
    protocore_forward_stats stats; ///< the counters
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define FORWARD_OFF_CTX 0u
EMBED_STATIC_ASSERT(FORWARD_OFF_CTX + EMBED_SIZEOF(struct ForwardStorage) <= PROTOCORE_FORWARD_BORROW,
                    "PROTOCORE_FORWARD_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define FORWARD_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct ForwardStorage *)(const void *)((w) + FORWARD_OFF_CTX),                        \
        default: (struct ForwardStorage *)(void *)((w) + FORWARD_OFF_CTX))

// The one time source (server/clock/clock.h). Clock.ms holds the LAST reading, and is not a live
// read. A rate window that reads only Clock.ms measures against the last stamp of another module.
// Thus take the reading, then report it.
static embed_u32 fwd_now(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

// Layer 1 owns the interface registry; these three set its call members and read its outcome.

// Whether layer 1 holds interface @p id.
static embed_bool fwd_iface_present(embed_u8 id)
{
    PhysicalV.iface.id = id;
    Physical.iface_present(protocore_physical_span());
    return PhysicalV.ok;
}

// The interface id in row @p i of the layer 1 registry, or PROTOCORE_IF_NONE.
static embed_i16 fwd_iface_at(embed_u8 i)
{
    PhysicalV.iface.i = i;
    Physical.iface_at(protocore_physical_span());
    return PhysicalV.i16;
}

// Give the current frame to layer 1 for interface @p id.
static embed_bool fwd_iface_send(const embed_u8 *work, embed_u8 id)
{
    (void)work;
    PhysicalV.iface.id = id;
    PhysicalV.iface.data = ForwardV.frame.data;
    PhysicalV.iface.len = ForwardV.frame.len;
    Physical.iface_send(protocore_physical_span());
    return PhysicalV.ok;
}

// What the controls on forwarding say about one (src, dst) pair. RFC 1812 sec 5.3.11.
EMBED_ENUM_BYTE(resolve_result, RESOLVE_RESULT_R_NOROUTE, RESOLVE_RESULT_R_DENY, RESOLVE_RESULT_R_ALLOW, );

// Resolve the control on forwarding for (src_if -> dst): a DENY wins; otherwise the first matching
// ALLOW governs and its index lands in @p allow_idx. Otherwise nothing matched.
static resolve_result fwd_resolve(embed_u8 *work, embed_u8 dst, int *allow_idx)
{
    const embed_u8 src = ForwardV.src_if;
    int allow = -1;
    embed_bool deny = EMBED_FALSE;
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_RULES; i++)
    {
        const rule *r = &FORWARD_CTX(work)->rules[i];
        if (!r->used || r->src != src || r->dst != dst)
        {
            continue;
        }
        if (r->action == PROTOCORE_FWD_DENY)
        {
            deny = EMBED_TRUE;
        }
        else if (allow < 0)
        {
            allow = (int)i;
        }
    }
    if (deny)
    {
        return RESOLVE_RESULT_R_DENY;
    }
    if (allow >= 0)
    {
        *allow_idx = allow;
        return RESOLVE_RESULT_R_ALLOW;
    }
    return RESOLVE_RESULT_R_NOROUTE;
}

// Fixed one-second window rate cap: true when the count gets to the cap, which drops the frame.
// RFC 1812 sec 5.3.6. The controls and the policy routes share it, and keep the same two fields.
static embed_bool rate_gate(embed_u32 *window_start, embed_u16 *count, embed_u16 rate_cap)
{
    if (rate_cap == 0)
    {
        return EMBED_FALSE; // uncapped
    }
    embed_u32 now = fwd_now();
    if ((now - *window_start) >= 1000)
    {
        *window_start = now;
        *count = 0;
    }
    if (*count >= rate_cap)
    {
        return EMBED_TRUE;
    }
    (*count)++;
    return EMBED_FALSE;
}

static embed_bool rate_exceeded(rule *r)
{
    return rate_gate(&r->window_start, &r->count, r->rate_cap);
}

// Does a stored byte pattern match this frame? The match compares @p patlen bytes at @p offset,
// under @p pattern_mask, with an already-masked @p pattern. A patlen of 0 matches any content. A frame
// shorter than offset + patlen does not match.
static embed_bool pat_match(embed_u16 offset, const embed_u8 *pattern, const embed_u8 *pattern_mask, embed_u8 patlen,
                            const embed_u8 *data, embed_u16 len)
{
    if (patlen == 0)
    {
        return EMBED_TRUE;
    }
    if ((embed_u32)offset + patlen > len)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0; i < patlen; i++)
    {
        if ((data[offset + i] & pattern_mask[i]) != pattern[i])
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Does an access-list entry match this frame? Its source interface, then its byte pattern.
static embed_bool acl_match(const acl_entry *a, embed_u8 src, const embed_u8 *data, embed_u16 len)
{
    if (a->src != PROTOCORE_FWD_IF_ANY && a->src != src)
    {
        return EMBED_FALSE;
    }
    return pat_match(a->offset, a->pattern, a->pattern_mask, a->patlen, data, len);
}

// The access list: the first matching entry's action decides, otherwise the fallback.
// RFC 1812 sec 5.3.9.
static embed_bool fwd_acl_permits(embed_u8 *work)
{
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_ACL; i++)
    {
        const acl_entry *a = &FORWARD_CTX(work)->acl[i];
        if (a->used && acl_match(a, ForwardV.src_if, ForwardV.frame.data, ForwardV.frame.len))
        {
            return a->action == PROTOCORE_FWD_ALLOW;
        }
    }
    return FORWARD_CTX(work)->acl_default == PROTOCORE_FWD_ALLOW;
}

// Copy @p patlen already-masked bytes of @p pattern and @p pattern_mask into @p dst_pattern / @p dst_mask.
// Set the rest of both to zero.
static void pat_store(embed_u8 *dst_pattern, embed_u8 *dst_mask, const embed_u8 *pattern, const embed_u8 *pattern_mask,
                      embed_u8 patlen)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dst_pattern, .val = 0, .bytes = PROTOCORE_FWD_ACL_PATLEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dst_mask, .val = 0, .bytes = PROTOCORE_FWD_ACL_PATLEN);
    for (embed_u8 k = 0; k < patlen; k++)
    {
        dst_pattern[k] = (embed_u8)(pattern[k] & pattern_mask[k]);
        dst_mask[k] = pattern_mask[k];
    }
}

// A pattern longer than the row, or a null pattern / mask with a non-zero length, is not storable.
static embed_bool pat_args_valid(const FwdMatchArgs *m)
{
    if (m->patlen > PROTOCORE_FWD_ACL_PATLEN)
    {
        return EMBED_FALSE;
    }
    return m->patlen == 0 || (m->pattern != EMBED_NULL && m->pattern_mask != EMBED_NULL);
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FORWARD_BORROW persistent bytes
} ForwardOwnCtx;
static ForwardOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(forward_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FORWARD_BORROW));
LocusCarcerum(forward_span_site, MMGR_MINIMUM_SECURITY(forward_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_forward_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&forward_span_site.forward_span_cells, PROTOCORE_FORWARD_BORROW);
        // An empty access list passes every frame. The borrow arrives as zeros, which reads as
        // PROTOCORE_FWD_DENY. The carve happens one time. Thus the default goes on here.
        FORWARD_CTX(s_own.borrow)->acl_default = PROTOCORE_FWD_ALLOW;
    }
    return s_own.borrow;
}

void protocore_forward_reset(embed_u8 *work)
{
    // The interfaces belong to layer 1. A reset of this plane leaves them registered.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = FORWARD_CTX(work)->rules, .val = 0,
               .bytes = EMBED_SIZEOF(FORWARD_CTX(work)->rules));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = FORWARD_CTX(work)->acl, .val = 0,
               .bytes = EMBED_SIZEOF(FORWARD_CTX(work)->acl));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = FORWARD_CTX(work)->routes, .val = 0,
               .bytes = EMBED_SIZEOF(FORWARD_CTX(work)->routes));
    FORWARD_CTX(work)->acl_default = PROTOCORE_FWD_ALLOW;
#if PROTOCORE_FWD_INSPECT
    FORWARD_CTX(work)->inspector = EMBED_NULL;
    FORWARD_CTX(work)->inspect_ctx = EMBED_NULL;
#endif
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &FORWARD_CTX(work)->stats, .val = 0,
               .bytes = EMBED_SIZEOF(FORWARD_CTX(work)->stats));
}

void protocore_forward_acl_set_default(embed_u8 *work)
{
    FORWARD_CTX(work)->acl_default = ForwardV.acl.fallback;
}

void protocore_forward_acl_add(embed_u8 *work)
{
    ForwardV.ok = EMBED_FALSE;
    if (!pat_args_valid(&ForwardV.match))
    {
        return;
    }
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_ACL; i++)
    {
        acl_entry *a = &FORWARD_CTX(work)->acl[i];
        if (a->used)
        {
            continue;
        }
        pat_store(a->pattern, a->pattern_mask, ForwardV.match.pattern, ForwardV.match.pattern_mask,
                  ForwardV.match.patlen);
        a->offset = ForwardV.match.offset;
        a->src = ForwardV.src_if;
        a->patlen = ForwardV.match.patlen;
        a->action = ForwardV.acl.action;
        a->used = EMBED_TRUE;
        ForwardV.ok = EMBED_TRUE;
        return;
    }
    // table full
}

void protocore_forward_route_add(embed_u8 *work)
{
    ForwardV.ok = EMBED_FALSE;
    if (!pat_args_valid(&ForwardV.match))
    {
        return;
    }
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_ROUTES; i++)
    {
        route *rt = &FORWARD_CTX(work)->routes[i];
        if (rt->used)
        {
            continue;
        }
        pat_store(rt->pattern, rt->pattern_mask, ForwardV.match.pattern, ForwardV.match.pattern_mask,
                  ForwardV.match.patlen);
        rt->window_start = 0;
        rt->offset = ForwardV.match.offset;
        rt->rate_cap = ForwardV.route.rate_cap_per_sec;
        rt->count = 0;
        rt->src = ForwardV.src_if;
        rt->patlen = ForwardV.match.patlen;
        rt->egress = ForwardV.route.egress_if;
        rt->used = EMBED_TRUE;
        ForwardV.ok = EMBED_TRUE;
        return;
    }
    // table full
}

void protocore_forward_add_rule(embed_u8 *work)
{
    ForwardV.ok = EMBED_FALSE;
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_RULES; i++)
    {
        rule *r = &FORWARD_CTX(work)->rules[i];
        if (r->used)
        {
            continue;
        }
        r->window_start = 0;
        r->rate_cap = ForwardV.rule.rate_cap_per_sec;
        r->count = 0;
        r->src = ForwardV.src_if;
        r->dst = ForwardV.rule.dst_if;
        r->action = ForwardV.rule.action;
        r->used = EMBED_TRUE;
        ForwardV.ok = EMBED_TRUE;
        return;
    }
    // table full
}

// The first policy route that matches decides the frame. The frame leaves on that one next hop, or
// the plane drops it. Return true when a route matched, and write the count of next hops to ns->n.
// RFC 1812 sec 5.2.4.3.
static embed_bool fwd_policy_route(embed_u8 *work)
{
    for (embed_u8 i = 0; i < PROTOCORE_FWD_MAX_ROUTES; i++)
    {
        route *rt = &FORWARD_CTX(work)->routes[i];
        if (!rt->used || (rt->src != PROTOCORE_FWD_IF_ANY && rt->src != ForwardV.src_if))
        {
            continue;
        }
        if (!pat_match(rt->offset, rt->pattern, rt->pattern_mask, rt->patlen, ForwardV.frame.data, ForwardV.frame.len))
        {
            continue;
        }
        FORWARD_CTX(work)->stats.policy_routed++;
        if (rt->egress == ForwardV.src_if) // a frame never leaves on the interface it arrived on
        {
            return EMBED_TRUE;
        }
        if (!fwd_iface_present(rt->egress)) // an unregistered next hop drops the frame
        {
            FORWARD_CTX(work)->stats.send_fail++;
            return EMBED_TRUE;
        }
        if (rate_gate(&rt->window_start, &rt->count, rt->rate_cap))
        {
            FORWARD_CTX(work)->stats.rate_dropped++;
            return EMBED_TRUE;
        }
        if (fwd_iface_send(work, rt->egress))
        {
            FORWARD_CTX(work)->stats.forwarded++;
            ForwardV.n = 1;
            return EMBED_TRUE;
        }
        FORWARD_CTX(work)->stats.send_fail++;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

void protocore_forward_ingress(embed_u8 *work)
{
    ForwardV.n = 0;
    FORWARD_CTX(work)->stats.frames_in++;
    if (!fwd_acl_permits(work)) // the access list runs before any control on forwarding
    {
        FORWARD_CTX(work)->stats.acl_denied++;
        return;
    }
#if PROTOCORE_FWD_INSPECT
    // The inspection hook reads the frame between the access list and the route lookup.
    if (FORWARD_CTX(work)->inspector &&
        FORWARD_CTX(work)->inspector(ForwardV.src_if, ForwardV.frame.data, ForwardV.frame.len,
                                     FORWARD_CTX(work)->inspect_ctx) == PROTOCORE_FWD_INSPECT_DROP)
    {
        FORWARD_CTX(work)->stats.inspect_dropped++;
        return;
    }
#endif
    // A policy route comes before the (src, dst) fan-out. The first route that matches sends the frame
    // to its one next hop, and ends the walk-through.
    if (fwd_policy_route(work))
    {
        return;
    }
    embed_u8 n = 0;
    for (embed_u8 i = 0; i < PROTOCORE_PHY_MAX_IFACES; i++)
    {
        embed_i16 dst = fwd_iface_at(i);
        if (dst == PROTOCORE_IF_NONE || (embed_u8)dst == ForwardV.src_if) // never back out the source
        {
            continue;
        }
        int idx = -1;
        resolve_result r = fwd_resolve(work, (embed_u8)dst, &idx);
        if (r == RESOLVE_RESULT_R_NOROUTE)
        {
            continue;
        }
        if (r == RESOLVE_RESULT_R_DENY)
        {
            FORWARD_CTX(work)->stats.blocked++;
            continue;
        }
        if (rate_exceeded(&FORWARD_CTX(work)->rules[idx]))
        {
            FORWARD_CTX(work)->stats.rate_dropped++;
            continue;
        }
        if (fwd_iface_send(work, (embed_u8)dst))
        {
            FORWARD_CTX(work)->stats.forwarded++;
            n++;
        }
        else
        {
            FORWARD_CTX(work)->stats.send_fail++;
        }
    }
    ForwardV.n = n;
}

void protocore_forward_get_stats(embed_u8 *work)
{
    ForwardV.stats = FORWARD_CTX(work)->stats;
}

#if PROTOCORE_FWD_INSPECT
void protocore_forward_set_inspector(embed_u8 *work)
{
    FORWARD_CTX(work)->inspector = ForwardV.inspect.fn;
    FORWARD_CTX(work)->inspect_ctx = ForwardV.inspect.ctx;
}
#endif

/** @brief The operands and the outcome. */
ForwardVars ForwardV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FORWARD
