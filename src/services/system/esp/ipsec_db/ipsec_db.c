// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ipsec_db.c
 * @brief IPsec SPD + SAD (RFC 4301) - see ipsec_db.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_IKEV2

#include "memoria_operor/memoria_operor.h"
#include "services/system/esp/ipsec_db/ipsec_db.h"

EMBED_BEGIN_DECLS

// addr is within the inclusive [lo, hi] range. Addresses are big-endian. Thus a byte-wise unsigned compare
// (memcmp) is the numeric compare.
static embed_bool in_range(const embed_u8 *addr, const embed_u8 *lo, const embed_u8 *hi, embed_u8 len)
{
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = addr, .other = lo, .bytes = len) >= 0 &&
           EMBED_CALL(memor.cmp, MemoriaCfg, .src = addr, .other = hi, .bytes = len) <= 0;
}
static embed_bool port_in(embed_u16 p, embed_u16 lo, embed_u16 hi)
{
    return p >= lo && p <= hi;
}

// ── SPD ─────────────────────────────────────────────────────────────────────────────────────────

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_ipsec_db_protocore_ipsec_sad_find(const embed_u8 *work);
void protocore_ipsec_db_protocore_ipsec_selector_match(const embed_u8 *work);

void protocore_ipsec_db_protocore_ipsec_spd_init(const embed_u8 *work)
{
    (void)work;
    IpsecSpd *spd = IpsecDbV.protocore_ipsec_spd_init_args.spd;

    if (!spd)
    {
        return;
    }
    spd->count = 0;
}

void protocore_ipsec_db_protocore_ipsec_spd_add(const embed_u8 *work)
{
    (void)work;
    IpsecSpd *spd = IpsecDbV.protocore_ipsec_spd_add_args.spd;
    const IpsecSelector *sel = IpsecDbV.protocore_ipsec_spd_add_args.sel;
    IpsecAction action = IpsecDbV.protocore_ipsec_spd_add_args.action;
    embed_u32 sa_spi = IpsecDbV.protocore_ipsec_spd_add_args.sa_spi;

    if (!spd || !sel || spd->count >= PROTOCORE_IPSEC_SPD_MAX)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    IpsecPolicy *p = &spd->entries[spd->count];
    p->sel = *sel;
    p->action = action;
    p->sa_spi = (action == IPSEC_ACTION_PROTECT) ? sa_spi : 0;
    spd->count++;
    IpsecDbV.ok = EMBED_TRUE;
}

void protocore_ipsec_db_protocore_ipsec_selector_match(const embed_u8 *work)
{
    (void)work;
    const IpsecSelector *sel = IpsecDbV.protocore_ipsec_selector_match_args.sel;
    const IpsecFlow *flow = IpsecDbV.protocore_ipsec_selector_match_args.flow;

    if (!sel || !flow || !flow->src || !flow->dst)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (sel->addr_len != flow->addr_len) // different address family
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (sel->addr_len != 4 && sel->addr_len != 16)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (sel->ip_protocol != 0 && sel->ip_protocol != flow->ip_protocol)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (!in_range(flow->src, sel->src_lo, sel->src_hi, sel->addr_len))
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (!in_range(flow->dst, sel->dst_lo, sel->dst_hi, sel->addr_len))
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (!port_in(flow->src_port, sel->src_port_lo, sel->src_port_hi))
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (!port_in(flow->dst_port, sel->dst_port_lo, sel->dst_port_hi))
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    IpsecDbV.ok = EMBED_TRUE;
}

void protocore_ipsec_db_protocore_ipsec_spd_lookup(const embed_u8 *work)
{
    const IpsecSpd *spd = IpsecDbV.protocore_ipsec_spd_lookup_args.spd;
    const IpsecFlow *flow = IpsecDbV.protocore_ipsec_spd_lookup_args.flow;

    if (!spd || !flow)
    {
        IpsecDbV.ptr = EMBED_NULL;
        return;
    }
    for (embed_word i = 0; i < spd->count; i++) // first match wins (order is significant)
    {
        IpsecDbV.protocore_ipsec_selector_match_args.sel = &spd->entries[i].sel;
        IpsecDbV.protocore_ipsec_selector_match_args.flow = flow;
        protocore_ipsec_db_protocore_ipsec_selector_match(work);
        if (IpsecDbV.ok)
        {
            IpsecDbV.ptr = &spd->entries[i];
            return;
        }
    }
    IpsecDbV.ptr = EMBED_NULL;
}

void protocore_ipsec_db_protocore_ipsec_selector_from_ts(const embed_u8 *work)
{
    (void)work;
    IpsecSelector *out = IpsecDbV.protocore_ipsec_selector_from_ts_args.out;
    const IkeTrafficSelector *ts_src = IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src;
    const IkeTrafficSelector *ts_dst = IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst;

    if (!out || !ts_src || !ts_dst)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (ts_src->ts_type != ts_dst->ts_type)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (ts_src->addr_len != ts_dst->addr_len || (ts_src->addr_len != 4 && ts_src->addr_len != 16))
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (!ts_src->start_addr || !ts_src->end_addr || !ts_dst->start_addr || !ts_dst->end_addr)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    // Protocol: honor "any" (0) on either side; if both name a protocol they must agree.
    if (ts_src->ip_protocol != 0 && ts_dst->ip_protocol != 0 && ts_src->ip_protocol != ts_dst->ip_protocol)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    embed_u8 len = (embed_u8)ts_src->addr_len; // addr_len is an IP address length (<= 16), fits a embed_u8
    out->addr_len = len;
    out->ip_protocol = ts_src->ip_protocol ? ts_src->ip_protocol : ts_dst->ip_protocol;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->src_lo, .src = ts_src->start_addr, .bytes = len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->src_hi, .src = ts_src->end_addr, .bytes = len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->dst_lo, .src = ts_dst->start_addr, .bytes = len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->dst_hi, .src = ts_dst->end_addr, .bytes = len);
    out->src_port_lo = ts_src->start_port;
    out->src_port_hi = ts_src->end_port;
    out->dst_port_lo = ts_dst->start_port;
    out->dst_port_hi = ts_dst->end_port;
    IpsecDbV.ok = EMBED_TRUE;
}

// ── SAD ─────────────────────────────────────────────────────────────────────────────────────────

void protocore_ipsec_db_protocore_ipsec_sad_init(const embed_u8 *work)
{
    (void)work;
    IpsecSad *sad = IpsecDbV.protocore_ipsec_sad_init_args.sad;

    if (!sad)
    {
        return;
    }
    sad->count = 0;
    for (embed_word i = 0; i < PROTOCORE_IPSEC_SAD_MAX; i++)
    {
        sad->entries[i].valid = EMBED_FALSE;
    }
}

void protocore_ipsec_db_protocore_ipsec_sad_add(const embed_u8 *work)
{
    IpsecSad *sad = IpsecDbV.protocore_ipsec_sad_add_args.sad;
    embed_u32 spi = IpsecDbV.protocore_ipsec_sad_add_args.spi;
    const embed_u8 *dst = IpsecDbV.protocore_ipsec_sad_add_args.dst;
    embed_u8 addr_len = IpsecDbV.protocore_ipsec_sad_add_args.addr_len;
    const embed_u8 *key = IpsecDbV.protocore_ipsec_sad_add_args.key;
    const embed_u8 *salt = IpsecDbV.protocore_ipsec_sad_add_args.salt;
    embed_bool inbound = IpsecDbV.protocore_ipsec_sad_add_args.inbound;

    if (!sad || !dst || !key || !salt || (addr_len != 4 && addr_len != 16))
    {
        IpsecDbV.sa = EMBED_NULL;
        return;
    }
    IpsecDbV.protocore_ipsec_sad_find_args.sad = sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = spi;
    protocore_ipsec_db_protocore_ipsec_sad_find(work);
    if (IpsecDbV.sa) // SPIs are unique within a SAD
    {
        IpsecDbV.sa = EMBED_NULL;
        return;
    }
    IpsecSaEntry *e = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_IPSEC_SAD_MAX; i++)
    {
        if (!sad->entries[i].valid)
        {
            e = &sad->entries[i];
            break;
        }
    }
    if (!e) // full
    {
        IpsecDbV.sa = EMBED_NULL;
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = e, .val = 0, .bytes = EMBED_SIZEOF(*e));
    e->spi = spi;
    e->addr_len = addr_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->dst, .src = dst, .bytes = addr_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->key, .src = key, .bytes = PROTOCORE_ESP_KEY_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->salt, .src = salt, .bytes = PROTOCORE_ESP_SALT_LEN);
    e->seq = 0;
    e->inbound = inbound;
    if (inbound)
    {
        Esp.replay_init(work, &e->replay);
    }
    e->valid = EMBED_TRUE;
    sad->count++;
    IpsecDbV.sa = e;
}

void protocore_ipsec_db_protocore_ipsec_sad_find(const embed_u8 *work)
{
    (void)work;
    IpsecSad *sad = IpsecDbV.protocore_ipsec_sad_find_args.sad;
    embed_u32 spi = IpsecDbV.protocore_ipsec_sad_find_args.spi;

    if (!sad)
    {
        IpsecDbV.sa = EMBED_NULL;
        return;
    }
    for (embed_word i = 0; i < PROTOCORE_IPSEC_SAD_MAX; i++)
    {
        if (sad->entries[i].valid && sad->entries[i].spi == spi)
        {
            IpsecDbV.sa = &sad->entries[i];
            return;
        }
    }
    IpsecDbV.sa = EMBED_NULL;
}

void protocore_ipsec_db_protocore_ipsec_sad_remove(const embed_u8 *work)
{
    IpsecSad *sad = IpsecDbV.protocore_ipsec_sad_remove_args.sad;
    embed_u32 spi = IpsecDbV.protocore_ipsec_sad_remove_args.spi;

    IpsecDbV.protocore_ipsec_sad_find_args.sad = sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = spi;
    protocore_ipsec_db_protocore_ipsec_sad_find(work);
    IpsecSaEntry *e = IpsecDbV.sa;
    if (!e)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = e, .val = 0,
               .bytes = EMBED_SIZEOF(*e)); // wipe the key material with the slot
    e->valid = EMBED_FALSE;
    sad->count--; // the entry was valid, and the count has each valid entry
    IpsecDbV.ok = EMBED_TRUE;
}

void protocore_ipsec_db_protocore_ipsec_sad_next_seq(const embed_u8 *work)
{
    (void)work;
    IpsecSaEntry *sa = IpsecDbV.protocore_ipsec_sad_next_seq_args.sa;
    embed_u32 *seq_out = IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out;

    if (!sa || !seq_out)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    if (sa->seq == 0xFFFFFFFFu) // counter exhausted - must rekey before sending more (RFC 4303 §3.3.3)
    {
        IpsecDbV.ok = EMBED_FALSE;
        return;
    }
    sa->seq++; // pre-increment: the first packet uses sequence number 1
    *seq_out = sa->seq;
    IpsecDbV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
IpsecDbVars IpsecDbV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IKEV2
