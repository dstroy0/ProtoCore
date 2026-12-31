// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file gateway.c
 * @brief Radio / wireless gateway bridge - implementation.
 *
 * A static port table; protocore_gateway_uplink() envelopes a received frame and publishes it through
 * the installed northbound callback (per-port rate-capped, fail-closed), protocore_gateway_downlink()
 * routes a command to a port's transmit callback, and protocore_gateway_topic() formats a routing key.
 * Zero heap.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_GATEWAY

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/net/gateway/gateway.h"

#include "server/clock/clock.h" // protocore_millis(): the one time source the rate window reads

typedef struct
{
    protocore_gateway_tx_fn tx;
    void *ctx;
    embed_u32 window_start; // ms of the current uplink rate window
    embed_u16 rate_cap;     // uplink frames per second (0 = unlimited)
    embed_u16 count;        // uplinks in the current window
    embed_u8 id;
    protocore_gateway_kind kind;
    embed_bool used;
} port;

// All gateway state, owned by one instance (internal linkage): the port table, the
// northbound uplink callback + context, the topic prefix, the uplink sequence, and stats,
// grouped so it is one named owner, unreachable from any other translation unit.
typedef struct
{
    port ports[PROTOCORE_GW_MAX_PORTS];
    protocore_gateway_uplink_fn uplink;
    void *uplink_ctx;
    const char *prefix;
    embed_u32 seq;
    protocore_gateway_stats stats;
} GatewayCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define GATEWAY_OFF_CTX 0u
EMBED_STATIC_ASSERT(GATEWAY_OFF_CTX + EMBED_SIZEOF(GatewayCtx) <= PROTOCORE_GATEWAY_BORROW,
                    "PROTOCORE_GATEWAY_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    GATEWAY_OFF_CTX % EMBED_ALIGNOF(GatewayCtx) == 0,
    "GATEWAY_OFF_CTX is not a multiple of alignof(GatewayCtx) - GATEWAY_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define GATEWAY_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const GatewayCtx *)(const void *)((w) + GATEWAY_OFF_CTX),                                   \
        default: (GatewayCtx *)(void *)((w) + GATEWAY_OFF_CTX))

// The one time source (server/clock/clock.h). A caller that needs to drive the rate window - a
// test stepping it - installs its own clock with protocore_set_clock(), which governs every module.
static embed_u32 gw_now(void)
{
    Clock.millis(Clock.internal); // take a reading; Clock.ms is where the last one landed
    return Clock.ms;
}

// Returns a mutable port (callers mutate it). Thus it takes the owner by non-const reference.
static port *find_port(GatewayCtx *g, embed_u8 id)
{
    for (embed_u8 i = 0; i < PROTOCORE_GW_MAX_PORTS; i++)
    {
        if (g->ports[i].used && g->ports[i].id == id)
        {
            return &g->ports[i];
        }
    }
    return EMBED_NULL;
}

// Fixed 1-second window uplink rate cap; fail-closed (true = drop) once the cap is hit.
static embed_bool rate_exceeded(port *p)
{
    if (p->rate_cap == 0)
    {
        return EMBED_FALSE;
    }
    embed_u32 now = gw_now();
    if ((now - p->window_start) >= 1000)
    {
        p->window_start = now;
        p->count = 0;
    }
    if (p->count >= p->rate_cap)
    {
        return EMBED_TRUE;
    }
    p->count++;
    return EMBED_FALSE;
}

static embed_bool put_ch(char *buf, embed_u16 *pos, embed_u16 cap, char c)
{
    if ((embed_u16)(*pos + 1) >= cap) // keep room for the NUL
    {
        return EMBED_FALSE;
    }
    buf[(*pos)++] = c;
    return EMBED_TRUE;
}

static embed_bool put_u32(char *buf, embed_u16 *pos, embed_u16 cap, embed_u32 v)
{
    char tmp[10];
    embed_u8 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v)
    {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0)
    {
        if (!put_ch(buf, pos, cap, tmp[--n]))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_GATEWAY_BORROW persistent bytes
} GatewayOwnCtx;
static GatewayOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(gateway_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_GATEWAY_BORROW));
LocusCarcerum(gateway_span_site, MMGR_MAXIMUM_SECURITY(gateway_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_gateway_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&gateway_span_site.gateway_span_cells, PROTOCORE_GATEWAY_BORROW);
    }
    return s_own.borrow;
}

void protocore_gateway_reset(embed_u8 *work)
{

    EMBED_CALL(memor.set, MemoriaCfg, .dst = GATEWAY_CTX(work)->ports, .val = 0,
               .bytes = EMBED_SIZEOF(GATEWAY_CTX(work)->ports));
    GATEWAY_CTX(work)->uplink = EMBED_NULL;
    GATEWAY_CTX(work)->uplink_ctx = EMBED_NULL;
    GATEWAY_CTX(work)->prefix = PROTOCORE_GW_DEFAULT_PREFIX;
    GATEWAY_CTX(work)->seq = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &GATEWAY_CTX(work)->stats, .val = 0,
               .bytes = EMBED_SIZEOF(GATEWAY_CTX(work)->stats));
}

embed_bool protocore_gateway_add_port(embed_u8 *work, const protocore_gateway_port_config *cfg)
{
    if (!cfg || find_port(GATEWAY_CTX(work), cfg->port_id))
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0; i < PROTOCORE_GW_MAX_PORTS; i++)
    {
        if (GATEWAY_CTX(work)->ports[i].used)
        {
            continue;
        }
        GATEWAY_CTX(work)->ports[i].tx = cfg->tx;
        GATEWAY_CTX(work)->ports[i].ctx = cfg->ctx;
        GATEWAY_CTX(work)->ports[i].window_start = 0;
        GATEWAY_CTX(work)->ports[i].rate_cap = cfg->rate_cap;
        GATEWAY_CTX(work)->ports[i].count = 0;
        GATEWAY_CTX(work)->ports[i].id = cfg->port_id;
        GATEWAY_CTX(work)->ports[i].kind = cfg->kind;
        GATEWAY_CTX(work)->ports[i].used = EMBED_TRUE;
        return EMBED_TRUE;
    }
    return EMBED_FALSE; // table full
}

void protocore_gateway_set_uplink_cb(embed_u8 *work, protocore_gateway_uplink_fn fn, void *ctx)
{

    GATEWAY_CTX(work)->uplink = fn;
    GATEWAY_CTX(work)->uplink_ctx = ctx;
}

void protocore_gateway_set_topic_prefix(embed_u8 *work, const char *prefix)
{

    GATEWAY_CTX(work)->prefix = prefix ? prefix : PROTOCORE_GW_DEFAULT_PREFIX;
}

embed_bool protocore_gateway_uplink(embed_u8 *work, embed_u8 port_id, embed_u16 src_addr, const embed_u8 *payload,
                                    embed_u16 len, embed_i16 rssi)
{
    GATEWAY_CTX(work)->stats.up_in++;
    port *p = find_port(GATEWAY_CTX(work), port_id);
    if (!p || !GATEWAY_CTX(work)->uplink || rate_exceeded(p))
    {
        GATEWAY_CTX(work)->stats.up_dropped++;
        return EMBED_FALSE;
    }
    protocore_gateway_msg msg;
    msg.payload = payload;
    msg.seq = GATEWAY_CTX(work)->seq++;
    msg.len = len;
    msg.src_addr = src_addr;
    msg.rssi = rssi;
    msg.port_id = port_id;
    msg.kind = p->kind;
    if (GATEWAY_CTX(work)->uplink(&msg, GATEWAY_CTX(work)->uplink_ctx))
    {
        GATEWAY_CTX(work)->stats.up_published++;
        return EMBED_TRUE;
    }
    GATEWAY_CTX(work)->stats.up_dropped++;
    return EMBED_FALSE;
}

embed_bool protocore_gateway_downlink(embed_u8 *work, embed_u8 port_id, embed_u16 dst_addr, const embed_u8 *payload,
                                      embed_u16 len)
{
    GATEWAY_CTX(work)->stats.down_in++;
    port *p = find_port(GATEWAY_CTX(work), port_id);
    if (!p || !p->tx || !p->tx(port_id, dst_addr, payload, len, p->ctx))
    {
        GATEWAY_CTX(work)->stats.down_dropped++;
        return EMBED_FALSE;
    }
    GATEWAY_CTX(work)->stats.down_sent++;
    return EMBED_TRUE;
}

embed_u16 protocore_gateway_topic(embed_u8 *work, const protocore_gateway_msg *msg, char *buf, embed_u16 buflen)
{
    if (!msg || !buf || buflen == 0)
    {
        return 0;
    }
    embed_u16 pos = 0;
    // Null is "never set", which is the default - stated here and not on the declaration so
    // the context carries no initializer and can live in a borrow that arrives zeroed.
    const char *prefix = GATEWAY_CTX(work)->prefix ? GATEWAY_CTX(work)->prefix : PROTOCORE_GW_DEFAULT_PREFIX;
    for (const char *s = prefix; *s; s++)
    {
        if (!put_ch(buf, &pos, buflen, *s))
        {
            return 0;
        }
    }
    // Sequential, not one `||` chain: the two '/' separators are written at different
    // positions (put_ch advances pos). Thus writing them as separate steps keeps each
    // append distinct and not repeating an identical-looking subexpression.
    if (!put_ch(buf, &pos, buflen, '/'))
    {
        return 0;
    }
    if (!put_u32(buf, &pos, buflen, msg->port_id))
    {
        return 0;
    }
    if (!put_ch(buf, &pos, buflen, '/'))
    {
        return 0;
    }
    if (!put_u32(buf, &pos, buflen, msg->src_addr))
    {
        return 0;
    }
    buf[pos] = '\0';
    return pos;
}

void protocore_gateway_get_stats(embed_u8 *work, protocore_gateway_stats *out)
{

    if (out)
    {
        *out = GATEWAY_CTX(work)->stats;
    }
}

#endif // PROTOCORE_ENABLE_GATEWAY
