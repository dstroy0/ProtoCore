// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_IFACE_BRIDGE

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "server/net/iface_bridge/iface_bridge/iface_bridge.h"
#include "shared/ip/ip.h"

EMBED_BEGIN_DECLS

/// The one owned mutable: the address:port -> bus rule table.
typedef struct
{
    BridgeRule rules[PROTOCORE_BRIDGE_MAX_RULES];
    embed_u8 count;
} BridgeCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define IFACE_BRIDGE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    IFACE_BRIDGE_OFF_CTX + EMBED_SIZEOF(BridgeCtx) <= PROTOCORE_IFACE_BRIDGE_BORROW,
    "PROTOCORE_IFACE_BRIDGE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    IFACE_BRIDGE_OFF_CTX % EMBED_ALIGNOF(BridgeCtx) == 0,
    "IFACE_BRIDGE_OFF_CTX is not a multiple of alignof(BridgeCtx) - IFACE_BRIDGE_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define IFACE_BRIDGE_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const BridgeCtx *)(const void *)((w) + IFACE_BRIDGE_OFF_CTX),                               \
        default: (BridgeCtx *)(void *)((w) + IFACE_BRIDGE_OFF_CTX))

// The entries that this file calls before their definitions.
void protocore_iface_bridge_find(embed_u8 *work);

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_IFACE_BRIDGE_BORROW persistent bytes
} IfaceBridgeOwnCtx;
static IfaceBridgeOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(iface_bridge_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_IFACE_BRIDGE_BORROW));
LocusCarcerum(iface_bridge_span_site, MMGR_MAXIMUM_SECURITY(iface_bridge_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_iface_bridge_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&iface_bridge_span_site.iface_bridge_span_cells,
                                                                 PROTOCORE_IFACE_BRIDGE_BORROW);
    }
    return s_own.borrow;
}

void protocore_iface_bridge_clear(embed_u8 *work)
{

    for (embed_u8 i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        IFACE_BRIDGE_CTX(work)->rules[i].used = EMBED_FALSE;
    }
    IFACE_BRIDGE_CTX(work)->count = 0;
}

void protocore_iface_bridge_add(embed_u8 *work)
{
    const BridgeRule *rule = IfaceBridgeV.add_args.rule;

    if (!rule)
    {
        IfaceBridgeV.ok = EMBED_FALSE;
        return;
    }
    IfaceBridgeV.find_args.port = rule->listen_port;
    IfaceBridgeV.find_args.proto = rule->proto;
    protocore_iface_bridge_find(work);
    if (IfaceBridgeV.rule)
    {
        IfaceBridgeV.ok = EMBED_FALSE;
        return; // a rule already binds this port+proto
    }
    for (embed_u8 i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        if (!IFACE_BRIDGE_CTX(work)->rules[i].used)
        {
            IFACE_BRIDGE_CTX(work)->rules[i] = *rule;
            IFACE_BRIDGE_CTX(work)->rules[i].used = EMBED_TRUE;
            IFACE_BRIDGE_CTX(work)->count++;
            IfaceBridgeV.ok = EMBED_TRUE;
            return;
        }
    }
    IfaceBridgeV.ok = EMBED_FALSE;
    return; // table full
}

void protocore_iface_bridge_map(embed_u8 *work)
{
    (void)work;
    const char *ip = IfaceBridgeV.map_args.ip;
    embed_u16 port = IfaceBridgeV.map_args.port;
    BridgeProto proto = IfaceBridgeV.map_args.proto;
    const BridgeTarget *target = IfaceBridgeV.map_args.target;

    if (!target)
    {
        IfaceBridgeV.ok = EMBED_FALSE;
        return;
    }
    BridgeRule r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &r, .val = 0, .bytes = EMBED_SIZEOF(r));
    r.listen_ip.family = PROTOCORE_IP_NONE; // "any interface" unless a valid address is given
    if (ip && ip[0])
    {
        IpV.args.text = ip;
        IpV.args.out = &r.listen_ip;
        Ip.parse(work);
        if (!IpV.ok)
        {
            IfaceBridgeV.ok = EMBED_FALSE;
            return; // malformed bind address
        }
    }
    r.listen_port = port;
    r.proto = proto;
    r.target = *target;
    IfaceBridgeV.add_args.rule = &r;
    protocore_iface_bridge_add(work);
    IfaceBridgeV.add_args.rule = EMBED_NULL;
}

void protocore_iface_bridge_find(embed_u8 *work)
{
    embed_u16 port = IfaceBridgeV.find_args.port;
    BridgeProto proto = IfaceBridgeV.find_args.proto;

    for (embed_u8 i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        if (IFACE_BRIDGE_CTX(work)->rules[i].used && IFACE_BRIDGE_CTX(work)->rules[i].listen_port == port &&
            IFACE_BRIDGE_CTX(work)->rules[i].proto == proto)
        {
            IfaceBridgeV.rule = &IFACE_BRIDGE_CTX(work)->rules[i];
            return;
        }
    }
    IfaceBridgeV.rule = EMBED_NULL;
}

void protocore_iface_bridge_count(embed_u8 *work)
{

    IfaceBridgeV.u8 = IFACE_BRIDGE_CTX(work)->count;
}

void protocore_iface_bridge_txn_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = IfaceBridgeV.txn_parse_args.buf;
    embed_word len = IfaceBridgeV.txn_parse_args.len;
    embed_u16 *write_len = IfaceBridgeV.txn_parse_args.write_len;
    embed_u16 *read_len = IfaceBridgeV.txn_parse_args.read_len;
    const embed_u8 **write_data = IfaceBridgeV.txn_parse_args.write_data;

    if (!buf || len < (embed_word)PROTOCORE_BRIDGE_TXN_HDR)
    {
        IfaceBridgeV.n = 0;
        return;
    }
    embed_u16 wl = (embed_u16)(((embed_u16)buf[0] << 8) | buf[1]);
    embed_u16 rl = (embed_u16)(((embed_u16)buf[2] << 8) | buf[3]);
    if (len < (embed_word)PROTOCORE_BRIDGE_TXN_HDR + wl)
    {
        IfaceBridgeV.n = 0;
        return; // the write payload has not fully arrived yet
    }
    if (write_len)
    {
        *write_len = wl;
    }
    if (read_len)
    {
        *read_len = rl;
    }
    if (write_data)
    {
        *write_data = buf + PROTOCORE_BRIDGE_TXN_HDR;
    }
    IfaceBridgeV.n = (embed_word)PROTOCORE_BRIDGE_TXN_HDR + wl;
}

void protocore_iface_bridge_txn_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = IfaceBridgeV.txn_build_args.out;
    embed_word cap = IfaceBridgeV.txn_build_args.cap;
    const embed_u8 *write_data = IfaceBridgeV.txn_build_args.write_data;
    embed_u16 write_len = IfaceBridgeV.txn_build_args.write_len;
    embed_u16 read_len = IfaceBridgeV.txn_build_args.read_len;

    embed_word need = (embed_word)PROTOCORE_BRIDGE_TXN_HDR + write_len;
    if (!out || cap < need)
    {
        IfaceBridgeV.n = 0;
        return;
    }
    out[0] = (embed_u8)(write_len >> 8);
    out[1] = (embed_u8)write_len;
    out[2] = (embed_u8)(read_len >> 8);
    out[3] = (embed_u8)read_len;
    if (write_len && write_data)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_BRIDGE_TXN_HDR, .src = write_data, .bytes = write_len);
    }
    IfaceBridgeV.n = need;
}

/** @brief The operands and the outcome. */
IfaceBridgeVars IfaceBridgeV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IFACE_BRIDGE
